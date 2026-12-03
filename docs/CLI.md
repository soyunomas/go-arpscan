# CLI reference

[Home](../README.md) · [Español](CLI.es.md)

Defaults for v1.4.0; use go-arpscan --help for the installed version.

## Targets

| Flag | Short | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `--config` | — | path | user config | YAML configuration file |
| `--profiles` | — | path | auto | Profile file |
| `--profile` | — | name | — | Named profile |
| `--interface` | `-I` | name | auto | Network interface |
| `--localnet` | `-l` | bool | false | Local IPv4 subnet |
| `--file` | `-f` | path | — | Target file; - for stdin |
| `--exclude` | — | list | — | Excluded IPv4 addresses/CIDRs |
| `--exclude-file` | — | path | — | Exclusion file |
| `--exclude-broadcast` | — | bool | false | Omit network/broadcast except /31 and /32 |
| `--numeric` | `-N` | bool | false | Disable DNS |

## Timing and engine

| Flag | Short | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `--scan-timeout` | — | duration | auto | Global deadline |
| `--host-timeout` | `-t` | duration | 500ms | Initial pass wait; --timeout alias |
| `--retry` | `-r` | int | 2 | Total attempts including first |
| `--interval` | `-i` | duration | 1ms | Minimum inter-packet interval |
| `--bandwidth` | `-B` | rate | — | Derive interval from bit rate |
| `--backoff` | `-b` | float | 1.5 | Retry wait multiplier |
| `--random` | `-R` | bool | false | Shuffle targets |
| `--randomseed` | — | int64 | 0 | Nonzero seed; zero uses time |
| `--fast` | — | bool | false | Linux FAST when eligible |
| `--cpuprofile` | — | path | — | CPU profile |

## Output and inventory

| Flag | Short | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `--quiet` | `-q` | bool | false | IP/MAC only; no vendor DB |
| `--plain` | `-x` | bool | false | Uncolored rows without header |
| `--json` | — | bool | false | JSON results and summary |
| `--csv` | — | bool | false | CSV records |
| `--state-file` | — | path | — | Save or read snapshot |
| `--diff` | — | bool | false | Compare saved and current scans |
| `--progress` | — | bool | false | Progress indicator on stderr |
| `--rtt` | `-D` | bool | false | Show RTT in table |
| `--pcapsavefile` | `-W` | path | — | Capture ARP replies (standard) |
| `--ignoredups` | `-g` | bool | false | Suppress repeated IP/MAC pairs |
| `--color` | — | enum | auto | auto, on, off |
| `--ouifile` | `-O` | path | auto | IEEE OUI file |
| `--iabfile` | — | path | auto | IEEE IAB file |
| `--macfile` | — | path | — | Custom MAC prefix map |
| `--update-vendors` | — | bool | false | Refresh vendor data; exclusive |

## Monitoring

| Flag | Short | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `--monitor` | — | bool | false | Continuous monitor; requires localnet |
| `--monitor-interval` | — | duration | 5m | Active probe interval |
| `--monitor-removal-threshold` | — | duration | 15m | Inactivity removal threshold |
| `--detect-arp-spoofing` | — | bool | false | Gateway anomaly alerts |
| `--monitor-gateway` | — | IPv4 | — | Gateway to monitor |
| `--webhook-url` | — | URL | — | HTTP event receiver |
| `--webhook-header` | — | list | — | Additional HTTP headers |

## Packet fields and lab modes

| Flag | Short | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `--arpspa` | `-s` | IPv4/string | interface IP | ARP source protocol address |
| `--arpsha` | `-u` | MAC | interface MAC | ARP source hardware address |
| `--srcaddr` | `-S` | MAC | interface MAC | Ethernet source address |
| `--destaddr` | `-T` | MAC | broadcast | Ethernet destination address |
| `--arptha` | `-w` | MAC | zero MAC | ARP target hardware address |
| `--arpop` | `-o` | int | 1 | ARP operation field |
| `--prototype` | `-y` | hex | 0x0806 | Ethernet protocol field |
| `--arphrd` | `-H` | int | 1 | ARP hardware type |
| `--arppro` | `-p` | hex | 0x0800 | ARP protocol type |
| `--arphln` | `-a` | int | 6 | ARP hardware length field |
| `--arppln` | `-P` | int | 4 | ARP protocol length field |
| `--padding` | `-A` | hex | — | Additional frame payload |
| `--llc` | `-L` | bool | false | LLC/SNAP framing |
| `--vlan` | `-Q` | int | -1 | 802.1Q ID 0–4095; -1 disables |
| `--snap` | `-n` | int | 65536 | PCAP capture length |
| `--detect-promisc` | — | IPv4 | — | Exclusive heuristic, not proof of sniffing |
| `--spoof` | — | IPv4 | — | Exclusive active lab mode; requires gateway |
| `--gateway` | — | IPv4 | — | Active lab gateway parameter |
| `--spoof-interval` | — | duration | 2s | Active lab mode timing |
| `--spoof-mac-timeout` | — | duration | 3s | MAC resolution timeout |
| `--spoof-restore-duration` | — | duration | 1s | Restoration duration |
| `--spoof-restore-interval` | — | duration | 100ms | Restoration interval |

## General

| Flag | Short | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `--verbose` | `-v` | count | 0 | Repeated flags increase diagnostics |
| `--version` | `-V` | bool | false | Print version |
| `--help` | `-h` | bool | false | Print help |

## Restrictions and target syntax

IPv4 only: individual addresses, CIDR, inclusive ranges, contiguous network:netmask and DNS names resolving to IPv4. Maximum expansion: 1,048,576 unique targets before exclusions. Network/broadcast included by default; --exclude-broadcast preserves /31 and /32 and does not change explicit ranges. Invalid exclusions fail. Localnet excludes target arguments and file input. JSON/CSV/plain/quiet are mutually exclusive. Diff requires a state file and no output-format flags. Monitor requires localnet and has its own output; webhook and gateway detection require monitor. Active lab modes are exclusive. Use either interval or bandwidth (decimal k/M/G); interval accepts Go durations, integer ms and 500u-style microseconds. Host timeout accepts Go durations or integer ms. An expired global deadline returns an error. Familiar arp-scan flags do not imply exact upstream parity.

## Output contract

JSON results contain ip, mac, rtt_ms, vendor and optional status. summary includes targets, responding_ips, devices_found, conflicting_ips, optional conflicts and multi_ip. CSV columns: ip, mac, rtt_ms, vendor, status. Text summaries go to stderr. Structured output and snapshots buffer results; normal table output can stream. Check the exit status before accepting an inventory.

## Configuration and vendors

Explicit flags override supported YAML/profile values. Profiles are searched at the explicit path, working directory, beside explicit config, then user configuration directory. Vendor files prefer /var/lib/go-arpscan, then the user configuration directory; missing files can be downloaded from IEEE. Quiet avoids vendor loading. Custom prefixes override IEEE entries. Templates: [config.complete.yaml](../config.complete.yaml), [profiles.yaml](../profiles.yaml).

Advanced packet and active lab modes can disrupt networks. Restrict to authorized isolated environments; see [SECURITY.md](../SECURITY.md).
