# DriverCell / LiveUpdate 手動 QEMU Runbook

- Status: Active runbook
- Audience: DriverCell / LiveUpdate の手動検証を行う contributor
- Related: [ドキュメントハブ](../README.md), [カーネルブートシーケンス](../kernel-boot-sequence.md), [ドライバ依存ガイドライン](../driver-dependency.md)

This runbook validates DriverCell-first `cell.*` commands and LiveUpdate behavior on QEMU using the `driver_cell_probe` fixture cells.

## Prerequisites

- Nightly toolchain from `rust-toolchain.toml` (includes `rust-src`)
- `x86_64-exorust-cell.json` (repo-local cell target spec for `cdylib` fixtures)
- Build kernel with `qemu-test-export` when using `cell.debug_fault(...)`

## Build Fixtures

```bash
bash scripts/build_runtime_boot_artifacts.sh --profile debug
```

Generated artifacts:

- `target/x86_64-exorust/debug/boot_artifacts/drivers/driver_cell_probe.cell`
- `target/x86_64-exorust/debug/boot_artifacts/drivers/driver_cell_probe_pci.cell`
- `target/x86_64-exorust/debug/boot_artifacts/cells/driver_cell_probe_v1.cell`
- `target/x86_64-exorust/debug/boot_artifacts/cells/driver_cell_probe_v2.cell`
- `target/x86_64-exorust/debug/cells/driver_cell_probe_v1.cell`
- `target/x86_64-exorust/debug/cells/driver_cell_probe_v2.cell`

## Launch QEMU (interactive ExoShell)

```bash
./scripts/run.sh --serial stdio --monitor --tcg
```

Shell mode selection via cmdline:

```bash
# default (recommended): shell=console
./scripts/run.sh --serial stdio --monitor --tcg --cmdline "shell=console"

# serial-only interactive shell
./scripts/run.sh --serial stdio --monitor --tcg --cmdline "shell=serial"
```

Notes:

- Canonical key is `shell=console|serial|both|off`.
- Shell launch mode is configured with `shell=console|serial|both|off`.

Confirm startup logs mention:

- `Loading driver Cells from boot artifacts...`
- `Deployed ... Cell(s) to /cells`
- `Loaded driver cell 'driver_cell_probe' as dcell=...`

## ExoShell Checks

1. Preflight

```text
cell.list()
cell.list()
cell.info(<dcell_id>)
cell.graph()
cell.inspect_artifact("/cells/driver_cell_probe_v1.cell")
cell.epoch_status()
```

Expected:

- `driver_cell_probe` exists
- `cell.list()` returns structured `Array<Map>`
- `cell.info(<dcell_id>)` contains `driver_domain.state = Running`
- `driver_domain.hot_swap_state = Idle`
- `driver_domain.loader_cell_id` and `driver_domain.domain_id` are populated
- `cell.graph()` returns `nodes/edges/stats`
- `cell.inspect_artifact(...)` reports `abi_metadata_present=false` only when the Type ID section is absent. Malformed section tables or dependency records return an error.

1. ABI metadata sanity check (before swap)

```text
cell.inspect_artifact("/cells/driver_cell_probe_v1.cell")
cell.inspect_artifact("/cells/driver_cell_probe_v2.cell")
```

Expected:

- Both artifacts expose compatible ABI metadata for the same driver role.
- If metadata is missing or clearly incompatible, do not proceed to `cell.swap(...)`.

1. Update -> Validating

```text
cell.swap(<dcell_id>, "/cells/driver_cell_probe_v2.cell")
cell.info(<dcell_id>)
```

Expected:

- `driver_domain.hot_swap_state = Validating`
- `driver_domain.validation_deadline_tick` is populated

1. Manual rollback during validation

```text
cell.rollback(<dcell_id>)
cell.info(<dcell_id>)
```

Expected:

- `driver_domain.hot_swap_state = Idle`
- `driver_domain.validation_deadline_tick = nil`
- `driver_domain.loader_cell_id` returns to previous value

1. Manual commit during validation

```text
cell.swap(<dcell_id>, "/cells/driver_cell_probe_v2.cell")
cell.commit(<dcell_id>)
cell.info(<dcell_id>)
```

Expected:

- `driver_domain.hot_swap_state = Idle`
- `driver_domain.validation_deadline_tick = nil`

1. Auto-commit after grace window (default ~60s)

```text
cell.swap(<dcell_id>, "/cells/driver_cell_probe_v2.cell")
cell.info(<dcell_id>)
sys.time()
```

Wait until the deadline passes, then run:

```text
cell.info(<dcell_id>)
```

Expected:

- `driver_domain.hot_swap_state = Idle`
- `driver_domain.validation_deadline_tick = nil`
- no new health failure recorded

1. Auto-rollback via injected panic (requires `qemu-test-export`)

```text
cell.swap(<dcell_id>, "/cells/driver_cell_probe_v2.cell")
cell.debug_fault(<dcell_id>, "panic")
cell.info(<dcell_id>)
```

Expected:

- rollback path runs during validation
- `driver_domain.hot_swap_state = Idle`
- `driver_domain.stats.restart_count` does not increase for this case

1. Optional: ABI mismatch rejection path

If you have a known-incompatible fixture, validate that loader rejects it without partial activation.

```text
cell.swap(<dcell_id>, "/cells/<incompatible>.cell")
cell.info(<dcell_id>)
```

Expected:

- swap request is rejected with validation failure reason
- active loader cell remains unchanged
- `driver_domain.hot_swap_state` returns to `Idle` without commit

1. Idle panic -> restart -> unload integrity

```text
cell.debug_fault(<dcell_id>, "panic")
cell.info(<dcell_id>)
cell.unload(<dcell_id>)
```

Expected:

- `driver_domain.stats.restart_count` increases
- cell returns to `Running`
- unload succeeds (loader registry remains consistent)

## Notes

- Use `cell.swap(...)` for DriverCell hot-swap operations.
- Legacy `cell <method> ...` command syntax was removed; use `cell.xxx(...)`.
- Rollback acceptance criteria should always include: state returns to `Idle`, old loader remains active, and no leaked in-flight references are observed.

## 関連文書

- [../README.md](../README.md)
- [../kernel-boot-sequence.md](../kernel-boot-sequence.md)
- [../driver-dependency.md](../driver-dependency.md)
