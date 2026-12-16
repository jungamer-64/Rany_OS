# Performance Targets Reference

- Status: Reference
- Audience: ベンチマーク目標、成功基準、測定手段を確認したい contributor
- Related: [../architecture.md](../architecture.md), [observability-debug.md](observability-debug.md), [api-reference.md](api-reference.md)

この文書は ExoRust の benchmark / measurement target の reference です。競合時は
[../architecture.md](../architecture.md) と
Accepted ADR を優先してください。

## 位置付け

- 本文書は `Canonical target` を数値化する補助文書である。
- ここで定義する目標は archive のまま棚上げせず、baseline に採択された measurement target として扱う。
- 実測の gate 化が未完了な項目は `implementation pending` と明記する。

## Target Table

| Metric | Target | Primary Measurement Path | Level |
| --- | --- | --- | --- |
| syscall 相当の direct call latency | `< 100ns` | micro benchmark / TSC | Canonical target |
| task handoff / context switch | `< 500ns` | executor benchmark / runtime trace | Canonical target |
| network throughput | `>= 10Gbps` | packet-identity/allocation benchmark plus real-NIC end-to-end measurement | Canonical target; real-NIC evidence required |
| local allocator latency | `< 50ns` per-core fast path | allocator micro benchmark | Canonical target |
| TLB miss rate | `< 0.1%` under SAS-oriented workload | PMU / `perf stat` / profiler | Canonical target |

## Measurement Sources

### 1. Kernel benchmark harness

- 実装:
  [../../kernel/src/test/benchmark.rs](../../kernel/src/test/benchmark.rs)
- TSC ベースの micro benchmark、throughput benchmark、summary 出力を持つ。network datapath は `rx_to_udp_endpoint`、`rx_to_tcp_endpoint`、`tcp_payload_to_driver_completion` を別々に測定し、packet backing identity、pool 容量差分、packet-pool lease 回数、kernel heap 割当回数の差分、処理 byte 数、cycle throughput を同じ record に含める。
- heap 差分は allocator 境界の成功回数であり、warmup 後の測定区間に他 CPU / task が行った割当も含む。pool 容量差分がゼロでも heap 無割当の証明にはならない。

### 2. Runtime / full-boot validation

- 実装:
  [../../kernel/src/test/runtime_dispatch.rs](../../kernel/src/test/runtime_dispatch.rs)
- `cargo run -p qemu_runner -- network network.zero_copy_benchmark` は、fake port の RX buffer completion から UDP endpoint または確立済み TCP 接続での本文取得までと、pool-backed TCP segment の構築から TX lease の completion までを boot 後の独立 runtime 上で測定する。各 core の protocol command は計測 task が同期的に drain するため、command worker の scheduling / affinity は測定対象外である。RX の区間には device write を模した frame 注入を、TX の区間には実際の TX queue worker の scheduling と fake driver による wire 長・checksum・payload 検査を含み、TX の計測には TCP 接続への収容、ACK 受信、再送を含めない。TCP 受信では相手フレームの準備と接続確立を計測前に済ませ、受信に伴う ACK 生成を含める。ACK の送信完了は待たず、専用の相手アドレスで TX 計測と分離する。
- `rx_event_to_udp_wake` は、通常のワーカーが稼働し、UDP 受信タスクが空キューで待機している状態で、テスト用ポートのイベント投入からデータグラム受信までを測定する。フレームの準備とサンプル間の待機は計測区間の外に置く。単独実行時は背景トラフィックを避けるため起動用 NIC を接続しない。
- TCG 上の cycle throughput は変更間の比較値であり、実 NIC throughput の代用ではない。
- QEMU VirtIO の RX/TX/recycle case は ownership と integration の gate であり、その測定値だけから実 NIC の `>= 10Gbps` 達成を主張しない。
- MM の比較は同一 release 構成で warm/cold alloc/free、連続領域、range 更新、CPU 間解放を分ける。p50/p99、throughput、保持量、IPI 数を build hash と対応付ける。現行の計測では、ヒープ・4 KiB フレーム・連続領域の割当・解放にはウォームアップ 10,000 回と測定 100,000 回、マッピング・属性更新・別 CPU での返却にはウォームアップ 128 回と測定 2,048 回を使う。ほかにオンラインの CPU がなければ、別 CPU での返却は未計測で、ゼロとして集計しない。QEMU の値は比較・整合性の証拠であり、ローカル allocator の `< 50ns` 達成を主張するには実機の測定を必要とする。

### 3. Graphics / device-specific benches

- 実装:
  [../../tools/framebuffer_bench/README.md](../../tools/framebuffer_bench/README.md)
- device / subsystem ごとの bench は個別 tool に分離してよいが、target table は本書に従う。

### 4. PMU / profiler / trace correlation

- raw counter:
  [../../kernel/src/diag/mod.rs](../../kernel/src/diag/mod.rs)
- profiler:
  [../../kernel/src/profiler/mod.rs](../../kernel/src/profiler/mod.rs)
- TLB miss、cache miss、branch miss、IPC は PMU / profiler / trace を組み合わせて評価する。

### QEMU release の比較

`QEMU_TEST_KERNEL_RELEASE=1` で、full-boot runner が release カーネルを署名して起動する。
起動時間は `boot-smoke` のシリアル出力に `BOOT COMPLETE!` が現れるまでのホスト側実時間で、UEFI とシリアルの転送時間を含む。

| プロファイル | 明示指定するケース | 測定区間 |
| --- | --- | --- |
| `boot-smoke` | `boot.smoke_cmdline_dispatch` | QEMU 起動からカーネルの起動完了通知まで |
| `scheduler` | `scheduler.performance` | yield 後の再開と、待機した同一 CPU のタスクを wake してから再開するまで |
| `mm` | `mm.performance` | 4 KiB フレームの割当・解放、8 ページの連続割当・マッピング、別 CPU でのバッチ解放 |
| `scheduler` | `scheduler.ipc_performance` | 同一ドメイン内の二つのチャネルを通る 64 B 型付きメッセージの往復 |
| `storage` | `storage.performance` | MemFS の 4 ページスナップショットと、NVMe・VirtIO の 1 ブロック DMA 読み出し・退役 |
| `network` | `network.zero_copy_benchmark` | 上記の RX・TX データパス |
| `iommu` | `iommu.performance` | 実際のリングと完了スロットを通るコマンドの往復。ハンドラは成功を返すテスト用の処理 |

比較する 2 つの作業コピーに同じ計測コードを適用し、それぞれにローカルテスト用の署名鍵を用意する。同じホストで次を実行する。

```sh
python scripts/compare_kernel_perf.py --baseline /path/to/baseline --candidate /path/to/candidate --output target/performance
```

`--suite scheduler` はスケジューラの 1・4 vCPU に絞る。既定では基準ビルド同士を 2 組測定後、変更前後を交互の順序で 5 組測定する。
出力する `summary.json` はカーネル ELF の SHA-256、ペアごとの差、中央値を含む。
`retained_bytes_delta` は、共有 PMM の空き 4 KiB フレーム数を測定前後で読み取り、（測定前 − 測定後）× 4096 で求める符号付きバイト数。正は空きの減少、負は増加を表す。別タスクの活動も含むため、対象ワークロードだけの変化とは限らない。
`tlb_ipis` は同区間の TLB shootdown IPI を送信側で数えた値。
別 CPU での返却は 32 ページ単位で測る。p50/p99 はバッチ全体の値で、処理量は返却ページ数で算出する。

## Acceptance Policy

- release artifact は benchmark 結果と build hash を対応付けて記録する。
- regression gate を CI へ完全統合できていない項目は `implementation pending` とする。
- workload ごとの差は許容するが、target table より緩い ad hoc 目標を subsystem 文書ごとに定義しない。

## Canonical target status

| Area | Current status |
| --- | --- |
| benchmark harness | 実装あり |
| CI regression gate | implementation pending |
| reproducible release artifacts for benchmark comparison | implementation pending |
| PMU-assisted latency attribution | 実装あり / 強化継続 |

## 非目標

- 単一ベンチマークだけで全 workload の妥当性を証明すること
- component doc ごとに異なる成功基準を定義すること
- benchmark 数値を authority / security policy の代替に使うこと

## 関連文書

- [../architecture.md](../architecture.md)
- [observability-debug.md](observability-debug.md)
- [api-reference.md](api-reference.md)
