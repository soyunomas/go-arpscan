# Architecture and operational limits

[Home](../README.md) · [Español](../README.es.md)

```mermaid
flowchart TD
 A["CLI / YAML / profiles"] --> B["Resolve IPv4 and exclusions"]
 B --> C{"FAST eligible?"}
 C -->|No| D["Standard: gopacket + libpcap"]
 C -->|Yes| E["FAST: AF_PACKET + sendmmsg"]
 D --> F["ScanStream: results + terminal error"]
 E --> F
 F --> G["Shared IP/MAC analysis"]
 G --> H["Table / JSON / CSV / state / monitor"]
```

| Package | Responsibility |
| --- | --- |
| [cmd/go-arpscan](../cmd/go-arpscan) | Cobra CLI |
| [config](../internal/config) | YAML and profiles |
| [network](../internal/network) | Targets, interfaces, raw sockets and packet helpers |
| [scanner](../internal/scanner) | Standard/FAST engines, context-aware results |
| [runner](../internal/runner) | Scan, diff, monitor and shared classification |
| [formatter](../internal/formatter) | Output and summary |
| [oui](../internal/oui) | IEEE data, custom prefixes, binary index |

## Engines

Standard serializes through gopacket and receives via libpcap; parser supports Ethernet II, single VLAN and LLC/SNAP. Nonstandard requests do not guarantee peer responses. FAST uses a prebuilt frame, flat target storage and ARP reply BPF filter. On amd64 sendmmsg batches when interval is zero; a positive interval uses individual packet submissions. Backpressure is retried and terminal I/O failures reported. The whole scan is not allocation-free.

Both engines consume sorted IPv4 targets, optionally shuffled using a nonzero seed. Feistel remains a legacy helper, not the active order mechanism. FAST falls back to standard for incompatible settings (VLAN, LLC, padding, advanced overrides, PCAP capture and certain snaplen values).

| Environment | Behavior |
| --- | --- |
| GOARPSCAN_TPACKET=1 | Experimental TPACKET_V3 RX_RING for FAST when initial host timeout is at least 150 ms; setup failure falls back. |
| GOARPSCAN_TX_RING=1 | Warning and sendmmsg fallback; TX_RING disabled. |
| GOARPSCAN_NOAFFINITY=1 | Disable CPU affinity; otherwise use allowed CPUs and restore original affinity on exit. |

## Platform status

Linux amd64 is validated and published. Linux arm64 has a Makefile target but the FAST sendmmsg implementation is amd64-specific: do not assume it compiles or works. macOS/BSD standard engine is intended to be portable via libpcap, and Windows has a cross-build target, but neither has a validated v1.4.0 binary or runtime guarantee.

## Timing and results

Retry counts total attempts. Each pass probes unanswered targets, then waits for replies. The default global budget includes a conservative transmission estimate, sum of all pass waits with backoff and safety margin (at least one second). Explicit deadline takes priority; expiration is an incomplete scan. RTT is latest recorded submission timing, not hardware timestamps.

| Counter | Meaning |
| --- | --- |
| targets | Resolved filtered IPs |
| responding_ips | Distinct responding IPs |
| devices_found | Distinct observed MACs |
| conflicting_ips | IPs associated with multiple observed MACs |

Duplicate = repeated IP/MAC pair. Conflict = new MAC for observed IP. Multi-IP = observed MAC answering for another IP. Row status is singular; summaries provide aggregate observations. ARP cannot authenticate a host. Proxy ARP, MAC rotation/virtualization and nonresponders limit physical inventory accuracy. ARP is local layer-2 discovery, not routed or IPv6 discovery.

Diff currently compares one MAC per IP, not full conflict history. Monitor tracks host state by IP; gateway anomaly detection relies on its initial baseline. Webhooks are best-effort, with up to eight concurrent deliveries; excess events remain on stdout. They are not a durable queue.

## Validation scope

[CI for v1.4.0](https://github.com/soyunomas/go-arpscan/actions/runs/47157152948) passed vet, unit/race tests, build, integration and packaging. [Integration script](../run_all_tests.sh) uses isolated veth namespaces, two addresses on one MAC, standard and FAST, a request for RX_RING (may fall back), empty results, JSON/CSV/quiet/state, invalid exclusions and deadline errors. This does not cover every packet variant, monitoring scenario or hardware platform. See [roadmap](../ROADMAP.md).
