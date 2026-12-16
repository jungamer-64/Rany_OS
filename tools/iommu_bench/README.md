# IOMMU Command Queue Bench

- Status: Component detail / benchmark guide
- Audience: IOMMU command queue / IOVA allocator の性能を追う contributor
- Related: [ドキュメントハブ](../../docs/README.md), [カーネルブートシーケンス](../../docs/kernel-boot-sequence.md), [性能目標](../../docs/reference/performance-targets.md)

## 概要

The host-side Criterion microbench source is retained for historical reference.
It relies on the old `rany_os::io::iommu_cmdqueue` module and queue constructors,
which the current kernel crate no longer exposes. The host microbench cannot run
against the current checkout.

Historical benchmark cases:

- cq_submit_sync_single_thread
- cq_submit_sync_4_producers
- cq_submit_async_single_thread

See [Performance targets](../../docs/reference/performance-targets.md) for the
separate kernel benchmark workflow.

## IOVA Bitmap Benchmarks

IOVA Bitmap performance tests are migrated into the QEMU full-boot flow.
Run through the official 2-layer entrypoints:

```bash
# Run host pure tier
cargo test

# Run full-boot required tier
cargo test -p qemu-tests fullboot_pr_required -- --exact --nocapture
```

These tests compare:

- **IovaBitmap (Legacy)**: Original implementation
- **IovaBitmapV2**: New implementation using HugePageBitmap from mm module
- **IovaAllocatorSimple**: Generic allocator with both backends

## 関連文書

- [../../docs/README.md](../../docs/README.md)
- [../../docs/kernel-boot-sequence.md](../../docs/kernel-boot-sequence.md)
