#!/usr/bin/env python3
"""Collect interleaved release full-boot measurements from two worktrees."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess

SCHEDULER = (("scheduler", "scheduler.performance", 1), ("scheduler", "scheduler.performance", 4))
ALL_CASES = (
    ("boot-smoke", "boot.smoke_cmdline_dispatch", 1),
    *SCHEDULER,
    ("mm", "mm.performance", 4),
    ("scheduler", "scheduler.ipc_performance", 1),
    ("storage", "storage.performance", 4),
    ("network", "network.zero_copy_benchmark", 4),
    ("iommu", "iommu.performance", 1),
)
ADDITIONAL_CASES = (
    ("scheduler", "scheduler.direct_call_performance", 1),
    ("scheduler", "scheduler.remote_handoff_performance", 4),
    ("mm", "mm.heap_performance", 4),
)
CASE_CHOICES = ALL_CASES + ADDITIONAL_CASES


def read_metrics(output, serial):
    metrics = {}
    workload_statuses = {}
    repeated = {}
    for line in serial.splitlines():
        if "[kernel-perf]" in line:
            fields = dict(re.findall(r"(\w+)=([^\s]+)", line.split("[kernel-perf]", 1)[1]))
            if "status" in fields:
                if "workload" in fields:
                    workload_statuses[fields["workload"]] = fields["status"]
            else:
                name = fields.pop("workload")
                values = {key: int(value) for key, value in fields.items()}
                if values["total_cycles"]:
                    ops_per_million = values["operations"] * 1_000_000 / values["total_cycles"]
                    values["ops_per_million_cycles"] = ops_per_million
                    values["bytes_per_million_cycles"] = ops_per_million * values["bytes_per_op"]
                metrics[name] = values
        elif "Zero-copy path record:" in line:
            fields = dict(re.findall(r"(\w+)=([^\s]+)", line.split("Zero-copy path record:", 1)[1]))
            name = "/".join(fields.pop(key) for key in ("path", "payload", "burst"))
            values = {key: int(value) for key, value in fields.items() if re.fullmatch(r"-?\d+", value)}
            if values["cycles"]:
                values["bytes_per_1000000_cycles"] = values["bytes"] * 1_000_000 / values["cycles"]
            for key, value in values.items():
                repeated.setdefault(name, {}).setdefault(key, []).append(value)
    for name, fields in repeated.items():
        metrics[name] = {key: statistics.median(values) for key, values in fields.items()}

    boot = re.search(r"\[boot-perf\] wall_us=(\d+)", output)
    if boot:
        metrics["boot_complete"] = {"wall_us": int(boot[1])}
    return metrics, workload_statuses


@contextmanager
def open_runner(root, log_path):
    env = os.environ | {
        "QEMU_TEST_ACCEL": os.environ.get("QEMU_TEST_ACCEL", "tcg"),
        "QEMU_TEST_KERNEL_RELEASE": "1",
    }
    command = ["cargo", "run", "--locked", "-p", "qemu_runner", "--", "--benchmark-session"]
    with subprocess.Popen(
        command, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
    ) as process:
        try:
            startup = []
            for line in process.stdout:
                if line.strip() == "[benchmark-session] ready":
                    break
                startup.append(line)
            else:
                log_path.write_text("".join(startup), encoding="utf-8")
                raise RuntimeError(f"benchmark runner failed to start, see {log_path}")
            log_path.write_text("".join(startup), encoding="utf-8")

            def run_case(profile, case_id, cpus, timeout, trial_log):
                with trial_log.open("w", encoding="utf-8", buffering=1) as log:
                    process.stdin.write(f"{profile}\t{case_id}\t{cpus}\t{timeout}\n")
                    process.stdin.flush()
                    for line in process.stdout:
                        if line.strip() == "[benchmark-session] passed":
                            return 0
                        if line.strip() == "[benchmark-session] failed":
                            break
                        log.write(line)
                return 1

            yield run_case
        finally:
            process.stdin.close()


def collect(root, case, log_base, runner=None):
    profile, case_id, cpus = case
    timeout = 600 if profile == "network" else 240
    trial_log = log_base.with_suffix(".runner.log")
    if runner is None:
        env = os.environ | {
            "QEMU_TEST_ACCEL": os.environ.get("QEMU_TEST_ACCEL", "tcg"),
            "QEMU_TEST_KERNEL_RELEASE": "1",
            "QEMU_TEST_SMP": str(cpus),
            "QEMU_TEST_MAX_CPUS": str(cpus),
            "QEMU_TEST_TIMEOUT_SECS": str(timeout),
        }
        command = ["cargo", "run", "--locked", "-p", "qemu_runner", "--", profile, case_id]
        run = subprocess.run(
            command, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace",
        )
        returncode, output = run.returncode, run.stdout
        trial_log.write_text(output, encoding="utf-8")
    else:
        returncode = runner(profile, case_id, cpus, timeout, trial_log)
        output = trial_log.read_text(encoding="utf-8")
    if returncode:
        raise RuntimeError(f"{case_id} SMP={cpus} failed, see {trial_log}")
    serial_path = re.search(r"\(log: ([^\r\n]+)\)\s*$", output)
    if not serial_path:
        raise RuntimeError(f"{case_id}: runner did not report its serial log")
    serial = Path(serial_path[1]).read_text(encoding="utf-8", errors="replace")
    log_base.with_suffix(".serial.log").write_text(serial, encoding="utf-8")
    metrics, workload_statuses = read_metrics(output, serial)
    if not metrics:
        raise RuntimeError(f"{case_id}: no performance results in {log_base.with_suffix('.serial.log')}")
    elf = root / "target" / "x86_64-exorust" / "release" / "exorust_kernel"
    with elf.open("rb") as image:
        digest = hashlib.file_digest(image, "sha256").hexdigest()
    result = {"elf_sha256": digest, "elf_bytes": elf.stat().st_size, "metrics": metrics}
    if workload_statuses:
        result["workload_statuses"] = workload_statuses
    return result


def compare(pairs, noise):
    samples = [
        ({"group": group, "pair": index, "side": side}, run["metrics"])
        for group, runs, sides in (("compare", pairs, ("a", "b")), ("noise", noise, ("a1", "a2")))
        for index, pair in enumerate(runs, 1)
        for side, run in zip(sides, pair)
    ]
    # Keep first-baseline order for shared fields, but include keys seen on any side.
    keys = dict.fromkeys(
        (name, field)
        for _, metrics in samples
        for name, fields in metrics.items()
        for field in fields
    )
    summary = {}
    omitted = {}
    for name, field in keys:
        missing = [
            sample
            for sample, metrics in samples
            if type(metrics.get(name, {}).get(field)) not in (int, float)
        ]
        if missing:
            omitted.setdefault(name, {})[field] = missing
            continue
        values = [(a["metrics"][name][field], b["metrics"][name][field]) for a, b in pairs]
        noise_values = [
            abs(b["metrics"][name][field] - a["metrics"][name][field]) for a, b in noise
        ]
        summary.setdefault(name, {})[field] = {
            "baseline": statistics.median(a for a, _ in values),
            "candidate": statistics.median(b for _, b in values),
            "paired_deltas": [b - a for a, b in values],
            "same_build_median_abs_delta": statistics.median(noise_values) if noise_values else None,
        }
    return summary, omitted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--suite", choices=("scheduler", "all"), default="all")
    parser.add_argument("--case", action="append", choices=sorted({case for _, case, _ in CASE_CHOICES}))
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--noise-pairs", type=int, default=2)
    parser.add_argument(
        "--reuse-runner", action="store_true",
        help="reuse a full-boot runner per worktree and boot a fresh guest for each trial",
    )
    args = parser.parse_args()
    if args.pairs < 1 or args.noise_pairs < 0:
        parser.error("require at least one comparison pair and nonnegative noise-pairs")
    roots = {"a": args.baseline.resolve(), "b": args.candidate.resolve()}
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    report = {}
    if args.case:
        selected = [
            case
            for requested in dict.fromkeys(args.case)
            for case in CASE_CHOICES
            if case[1] == requested and (args.suite == "all" or case[0] == "scheduler")
        ]
    else:
        selected = list(SCHEDULER if args.suite == "scheduler" else ALL_CASES)
    if not selected:
        parser.error("--case did not select any case in the requested suite")
    with ExitStack() as sessions:
        runners = {}
        if args.reuse_runner:
            for side, root in roots.items():
                runners[side] = sessions.enter_context(open_runner(root, output / f"runner-{side}.log"))
        compare_cases(selected, args, roots, output, report, runners)


def compare_cases(selected, args, roots, output, report, runners):
    for case in selected:
        _, name, cpus = case
        label = f"{name.replace('.', '-')}-smp{cpus}"

        def run_pair(kind, index, sides):
            results = {}
            for side in sides[:: 1 if index % 2 == 0 else -1]:
                key = "b" if side == "b" else "a"
                print(f"{label} {kind} {index + 1} {side}", flush=True)
                stem = output / f"{label}-{kind}-{index + 1}-{side}"
                results[side] = collect(roots[key], case, stem, runners.get(key))
            return tuple(results[side] for side in sides)

        noise = [run_pair("noise", index, ("a1", "a2")) for index in range(args.noise_pairs)]
        pairs = [run_pair("compare", index, ("a", "b")) for index in range(args.pairs)]
        baseline_runs = [run for pair in noise for run in pair] + [a for a, _ in pairs]
        if len({run["elf_sha256"] for run in baseline_runs}) != 1:
            raise RuntimeError(f"{label}: baseline changed between runs")
        if len({b["elf_sha256"] for _, b in pairs}) != 1:
            raise RuntimeError(f"{label}: candidate changed between runs")
        summary, omitted = compare(pairs, noise)
        report[label] = {"noise": noise, "pairs": pairs, "summary": summary}
        if omitted:
            report[label]["omitted_metrics"] = omitted
        (output / "summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
