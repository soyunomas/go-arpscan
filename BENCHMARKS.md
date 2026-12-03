# Benchmarks

[Home](README.md) · [Español](README.es.md)

## Historical baseline (before v1.4.0)

The earlier README recorded three rounds on a /24 with 256 targets (including network/broadcast), using arp-scan 1.9.7.

| Tool | Mean | Min | Max |
| --- | ---: | ---: | ---: |
| go-arpscan | 1.44 s (1437 ms) | 1.43 s | 1.44 s |
| arp-scan | 1.59 s (1593 ms) | 1.59 s | 1.60 s |

Reported elapsed-time reduction: approximately 9.8%. Hardware, exact build/configuration and per-run raw data were not documented. **These are historical figures, not measurements of v1.4.0.** The previous vendor comparison also identified D-Link International (e0:1c:fc), Beijing Xiaomi Mobile Software Co., Ltd (9c:9d:7e) and Xiaomi Communications Co Ltd (50:8e:49) where the local reference database returned Unknown; database versions matter.

## Reproducible checks

```bash
go test ./...
go test -race ./...
go test -bench=. -benchmem ./internal/scanner ./internal/network ./internal/oui
make build
sudo bash run_all_tests.sh
```

Integration uses isolated namespaces; it tests correctness, not a throughput threshold. Microbenchmarks measure individual functions. For comparable end-to-end testing, record commit, Go/kernel/CPU/NIC/libpcap, exact authorized targets, retry/timeout/interval settings, warmups, per-run times, median/p95, memory, unique IPs, MACs, conflicts and failures. Record actual engine and fallback selection.

The existing [benchmark_20.sh](benchmark_20.sh) auto-detects a live interface and constructs ranges that may extend outside its subnet. Review and constrain it to a dedicated authorized environment before use. It writes benchmark_results.csv; row counts are not necessarily unique devices. It is not the isolated integration suite or a validated current performance measurement.

Use --cpuprofile for CPU profiling. Standard Go benchmark commands replace nonexistent Makefile targets. TX_RING is disabled, so TX_RING versus sendmmsg comparisons are not meaningful in v1.4.0.
