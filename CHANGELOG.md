# Changelog

[Home](README.md) · [Español](README.es.md)

## [v1.4.1](https://github.com/soyunomas/go-arpscan/releases/tag/v1.4.1)

- Fix vendor updates: parse official IEEE IAB two-line ranges, preserving legacy compact prefixes and rejecting invalid downloads.
- Regression coverage for range boundaries, malformed records and preservation of existing files; live registry update in release validation.

## Documentation updates after v1.4.0

- Bilingual READMEs with current installation and device-count examples.
- Separate CLI, architecture, benchmarks, roadmap and security documents.
- Distinguish historical performance and theoretical portability from verified results.

## [v1.4.0](https://github.com/soyunomas/go-arpscan/releases/tag/v1.4.0) — 2026-12-03

- Added unique MAC counts, responding IPs, targets and conflicting IPs in summaries, JSON and state files.
- Corrected duplicate/conflict handling, cancellation, terminal I/O errors, timeout calculation, bounded IPv4 expansion, exclusion validation and deterministic order.
- Fixed configuration precedence, ARP layout validation, LLC/SNAP framing, requested ARP lengths, FAST pacing, affinity restoration and vendor index freshness.
- Bounded monitor webhook concurrency and improved baseline checks.
- Added regression tests, isolated integration and CI-gated release packaging.
- Disabled experimental TX_RING; retained sendmmsg and optional RX_RING.
- Published Debian amd64 package, Linux amd64 tarball and SHA-256 manifest.

[Successful CI](https://github.com/soyunomas/go-arpscan/actions/runs/47157152948). Other platforms and real-network performance are not comprehensively validated.

## Previous versions

- [v1.3.0](https://github.com/soyunomas/go-arpscan/releases/tag/v1.3.0)
- [v1.2.0](https://github.com/soyunomas/go-arpscan/releases/tag/v1.2.0)
- [All releases](https://github.com/soyunomas/go-arpscan/releases)
