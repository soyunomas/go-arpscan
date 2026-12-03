# go-arpscan

**ARP network discovery, inventory and monitoring in Go.**

[![Latest release](https://img.shields.io/github/v/release/soyunomas/go-arpscan)](https://github.com/soyunomas/go-arpscan/releases/latest)
[![Validation](https://github.com/soyunomas/go-arpscan/actions/workflows/audit-baseline.yml/badge.svg?branch=main)](https://github.com/soyunomas/go-arpscan/actions/workflows/audit-baseline.yml)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![MIT](https://img.shields.io/github/license/soyunomas/go-arpscan)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/soyunomas/go-arpscan/total)](https://github.com/soyunomas/go-arpscan/releases)

English | [Español](README.es.md)

Discover IPv4 neighbors on your local Ethernet segment, identify MAC vendors, spot IP conflicts and track changes between scans. The default engine uses libpcap; the optional FAST engine uses AF_PACKET on Linux. For network administrators and authorized security assessments.

```text
$ sudo go-arpscan -I eth0 --fast --localnet --ignoredups
IP Address       MAC Address        Status        Vendor
192.168.1.1      00:11:22:33:44:55                Example Router
192.168.1.10     00:11:22:33:44:66                Example Device
192.168.1.11     00:11:22:33:44:66  (Multi-IP)    Example Device

Scan completed. Devices found: 2 (unique MACs); responding IPs: 3/256; conflicting IPs: 0.
```

*Illustrative output; timestamps and alignment omitted. Devices found means unique observed MAC addresses, not necessarily physical devices.*

## Features

- IPv4 subnets, ranges, hostnames, target files and local networks.
- IEEE OUI/IAB and custom vendor mappings.
- Unique-device counts, duplicate replies, IP conflicts and multi-IP devices.
- JSON, CSV, plain and quiet output; PCAP capture with the standard engine.
- Snapshot comparison, continuous monitoring and JSON webhooks.
- Configurable timeouts, retries, pacing, exclusions and YAML profiles.

## Installation

The [v1.4.0 release](https://github.com/soyunomas/go-arpscan/releases/tag/v1.4.0) includes a Debian package, Linux amd64 tarball and SHA-256 checksums. Linux amd64 is the validated release platform. Scanning requires root privileges.

### Debian / Ubuntu (amd64)

```bash
curl -fLO https://github.com/soyunomas/go-arpscan/releases/download/v1.4.0/go-arpscan_1.4.0_amd64.deb
curl -fLO https://github.com/soyunomas/go-arpscan/releases/download/v1.4.0/SHA256SUMS
sha256sum --ignore-missing --check SHA256SUMS
sudo apt install ./go-arpscan_1.4.0_amd64.deb
go-arpscan --version
```

### Build from source

Install Go 1.22 or newer and enable CGO. On Debian/Ubuntu:

```bash
sudo apt install build-essential libpcap-dev git make
git clone https://github.com/soyunomas/go-arpscan.git
cd go-arpscan
git checkout v1.4.0
make build
sudo install -m 755 bin/go-arpscan /usr/local/bin/go-arpscan
```

See [platform limits](docs/ARCHITECTURE.md) before attempting other platforms.

## Quick start

Only scan authorized networks. Replace eth0 with the correct interface; create the target/exclusion files before using the last example.

```bash
sudo go-arpscan -I eth0 --localnet
sudo go-arpscan -I eth0 --fast 192.168.1.0/24
sudo go-arpscan -I eth0 --localnet --exclude-broadcast --exclude 192.168.1.10
sudo go-arpscan -I eth0 --localnet --json > inventory.json
sudo go-arpscan -I eth0 --localnet --csv > inventory.csv
sudo go-arpscan -I eth0 -D -W replies.pcap 192.168.1.1-192.168.1.100
sudo go-arpscan -I eth0 --file targets.txt --exclude-file exclusions.txt
```

### Device count

At successful completion, the text summary shows the unique MAC count, responding IPs, total targets and conflicting IPs. JSON and state files contain these fields in the summary object:

```json
{
  "targets": 256,
  "responding_ips": 3,
  "devices_found": 2,
  "conflicting_ips": 0
}
```

```bash
jq '.summary.devices_found' inventory.json
```

The command above requires jq. A MAC responding for several IPs counts once; a conflicting IP can contribute several distinct MACs. Duplicate replies do not increase the count. Proxy ARP, randomized MACs and silent hosts affect interpretation. CSV, plain and quiet keep summary text on stderr.

### Track changes and monitor

```bash
sudo go-arpscan -I eth0 --localnet --state-file baseline.json
sudo go-arpscan -I eth0 --localnet --diff --state-file baseline.json
sudo go-arpscan -I eth0 --localnet --monitor --monitor-interval 10m
```

Diff compares the saved inventory with a new scan. Monitor emits one JSON event per line; webhooks are optional and best-effort. Gateway anomaly detection relies on a baseline, not cryptographic authentication.

## Scan engines

| | Standard | FAST (`--fast`) |
| --- | --- | --- |
| Backend | gopacket / libpcap | Linux AF_PACKET, BPF, sendmmsg (amd64) |
| Use | General scanning, VLAN, LLC, PCAP | Standard Ethernet/IPv4 ARP |
| Pacing | Per packet | Per packet if positive; batching at zero |

Unsupported FAST configurations fall back to the standard engine. RX_RING is experimental; TX_RING is disabled in v1.4.0 and falls back to sendmmsg. See [architecture](docs/ARCHITECTURE.md).

## Configuration

Explicit flags take precedence over supported profile and YAML settings. Default configuration: ~/.config/go-arpscan/config.yaml (the user directory may differ under sudo). Use --config to select a path.

```yaml
interface: eth0
scan:
  retry: 2
  host-timeout: 500ms
  exclude-broadcast: true
ui:
  progress: true
output:
  rtt: true
```

See [config.complete.yaml](config.complete.yaml) and [profiles.yaml](profiles.yaml).

## Documentation

| Guide | Purpose |
| --- | --- |
| [CLI reference](docs/CLI.md) · [CLI en español](docs/CLI.es.md) | Flags, defaults, output and restrictions |
| [Architecture](docs/ARCHITECTURE.md) | Engines, timing, results and platform limits |
| [Benchmarks](BENCHMARKS.md) | Historical results and reproducible methodology |
| [Changelog](CHANGELOG.md) | Release history |
| [Roadmap](ROADMAP.md) | Remaining work |
| [Security](SECURITY.md) | Responsible use and vulnerability reporting |

## Development and validation

On Linux amd64 with Go, libpcap headers, a C compiler, iproute2 and Python 3:

```bash
go vet ./...
go test ./...
go test -race ./...
make build
sudo bash run_all_tests.sh
```

The integration suite uses isolated namespaces and a virtual Ethernet pair, not the host LAN. The [v1.4.0 validation](https://github.com/soyunomas/go-arpscan/actions/runs/47157152948) passed static analysis, tests, race detection, build, integration and Debian packaging. Other platforms and real-network performance are not comprehensively validated.

## License and responsible use

[MIT](LICENSE). Inspired by Roy Hills' [arp-scan](https://github.com/royhills/arp-scan). Advanced active security-testing modes can disrupt connectivity; restrict them to explicitly authorized isolated labs. See [SECURITY.md](SECURITY.md).
