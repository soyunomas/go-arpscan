# Roadmap

[Home](README.md) · [Español](README.es.md)

## Delivered by v1.4.0

IPv4 discovery, exclusions, standard/FAST engines, vendor lookup, diagnostics, structured output, profiles, state comparison, monitoring, webhooks, unique MAC counts and isolated Linux amd64 CI/release checks.

## Proposed next priorities

| Area | Work | Acceptance criterion |
| --- | --- | --- |
| Correctness | Broader VLAN/LLC, timeout, conflict and monitor integration fixtures | Representative regression coverage |
| Monitoring | Full IP/MAC sets in diff; evaluate durable webhook buffering | Conflict history and delivery failures testable |
| Performance | Fresh comparable measurements | Published environment, raw data, identical discovery metrics |
| RX_RING | Verify actual ring selection and behavior across kernels | Distinguish ring from fallback |
| TX_RING | Investigate reliability before re-enabling | No silent unsent packets; functional and performance validation |
| Portability | Assess arm64, macOS/BSD and Windows | Platform-specific build/runtime checks before binaries |
| Maintenance | Keep docs, CLI and packages aligned | Artifacts match tagged source |

These are proposed priorities, not promised dates or release numbers. Experimental functionality is not production-ready merely because it compiles.
