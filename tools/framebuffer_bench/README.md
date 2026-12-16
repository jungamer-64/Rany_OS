# Framebuffer Bench

- Status: Component detail / benchmark guide
- Audience: framebuffer 描画パスの性能回帰を確認したい contributor
- Related: [ドキュメントハブ](../../docs/README.md), [性能目標](../../docs/reference/performance-targets.md), [baseline](bench-baseline.md)

## 概要

- 方針: workspace から切り離した専用 bench crate と baseline を使う

This small crate provides Criterion microbenchmarks for the framebuffer draw paths.

This crate is intentionally excluded from the main workspace and declares its own
workspace in `Cargo.toml`.

Run the Criterion suite:

```powershell
cargo run --manifest-path tools/framebuffer_bench/Cargo.toml --release -- criterion
```

The `-- criterion` suffix is optional. Omitting it runs the same suite.

The runner exercises `draw_image` with four formats: BGRA8888, BGR888 (24-bit),
RGBA8888, and RGB565.

The `scanout_host_*` measurements use an exclusively retained host RAM allocation
to exercise the scanout store algorithm. They do not represent GPU-aperture
cache attributes or device bandwidth.

A small helper script `compare_bench.py` is provided to compare current Criterion medians against a stored baseline (`BENCH_BASELINE.json`). The GitHub Action `perf.yml` runs the benches and invokes this comparison to detect regressions.

When the benchmark workflow runs on a Pull Request, it will automatically post a comment on the PR with the comparison results and upload Criterion artifacts (the `target/criterion` directory) as a workflow artifact. If any benchmark exceeds the configured regression threshold, the perf job will fail and block merging if the repository enforces status checks.

## 関連文書

- [bench-baseline.md](bench-baseline.md)
- [../../docs/README.md](../../docs/README.md)
