# go-arpscan

**Descubrimiento, inventario y monitorización de redes ARP en Go.**

[![Latest release](https://img.shields.io/github/v/release/soyunomas/go-arpscan)](https://github.com/soyunomas/go-arpscan/releases/latest)
[![Validation](https://github.com/soyunomas/go-arpscan/actions/workflows/audit-baseline.yml/badge.svg?branch=main)](https://github.com/soyunomas/go-arpscan/actions/workflows/audit-baseline.yml)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![MIT](https://img.shields.io/github/license/soyunomas/go-arpscan)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/soyunomas/go-arpscan/total)](https://github.com/soyunomas/go-arpscan/releases)

[English](README.md) | Español

Detecta vecinos IPv4 del segmento Ethernet local, identifica fabricantes, encuentra conflictos de IP y compara escaneos. El motor estándar utiliza libpcap; FAST emplea AF_PACKET en Linux. Para administradores de red y auditorías autorizadas.

```text
$ sudo go-arpscan -I eth0 --fast --localnet --ignoredups
IP Address       MAC Address        Status        Vendor
192.168.1.1      00:11:22:33:44:55                Example Router
192.168.1.10     00:11:22:33:44:66                Example Device
192.168.1.11     00:11:22:33:44:66  (Multi-IP)    Example Device

Scan completed. Devices found: 2 (unique MACs); responding IPs: 3/256; conflicting IPs: 0.
```

*Salida ilustrativa, sin marcas de tiempo y con alineación simplificada. Devices found representa MAC únicas observadas, no necesariamente equipos físicos.*

## Características

- Subredes IPv4, rangos, nombres de host, ficheros de objetivos y red local.
- Fabricantes IEEE OUI/IAB y mapeos personalizados.
- Conteo de dispositivos, duplicados, conflictos de IP y equipos multi-IP.
- JSON, CSV, salida plana y mínima; captura PCAP con motor estándar.
- Comparación de instantáneas, monitorización continua y webhooks JSON.
- Tiempos de espera, reintentos, intervalos, exclusiones y perfiles YAML.

## Instalación

La [v1.4.0 release](https://github.com/soyunomas/go-arpscan/releases/tag/v1.4.0) incluye paquete Debian, archivo Linux amd64 y sumas SHA-256. Linux amd64 es la plataforma validada. Los escaneos requieren privilegios de root.

### Debian / Ubuntu (amd64)

```bash
curl -fLO https://github.com/soyunomas/go-arpscan/releases/download/v1.4.0/go-arpscan_1.4.0_amd64.deb
curl -fLO https://github.com/soyunomas/go-arpscan/releases/download/v1.4.0/SHA256SUMS
sha256sum --ignore-missing --check SHA256SUMS
sudo apt install ./go-arpscan_1.4.0_amd64.deb
go-arpscan --version
```

### Compilar desde código fuente

Instala Go 1.22 o superior y habilita CGO. En Debian/Ubuntu:

```bash
sudo apt install build-essential libpcap-dev git make
git clone https://github.com/soyunomas/go-arpscan.git
cd go-arpscan
git checkout v1.4.0
make build
sudo install -m 755 bin/go-arpscan /usr/local/bin/go-arpscan
```

Consulta los [límites de plataforma](docs/ARCHITECTURE.md) antes de compilar para otro sistema.

## Primer escaneo

Escanea solo redes autorizadas. Sustituye eth0 por la interfaz correspondiente; crea los ficheros de objetivos/exclusiones antes de usar el último ejemplo.

```bash
sudo go-arpscan -I eth0 --localnet
sudo go-arpscan -I eth0 --fast 192.168.1.0/24
sudo go-arpscan -I eth0 --localnet --exclude-broadcast --exclude 192.168.1.10
sudo go-arpscan -I eth0 --localnet --json > inventory.json
sudo go-arpscan -I eth0 --localnet --csv > inventory.csv
sudo go-arpscan -I eth0 -D -W replies.pcap 192.168.1.1-192.168.1.100
sudo go-arpscan -I eth0 --file targets.txt --exclude-file exclusions.txt
```

### Número de dispositivos encontrados

Al finalizar correctamente se muestran las MAC únicas, IP que respondieron, objetivos e IP con conflicto. JSON y ficheros de estado incluyen estos campos en el objeto summary:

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

El comando anterior requiere jq. Una MAC que responde por varias IP cuenta una vez; una IP en conflicto puede aportar varias MAC distintas. Los duplicados no aumentan el contador. Proxy ARP, MAC aleatorias y equipos que no responden limitan su interpretación. CSV, plano y quiet mantienen el resumen en stderr.

### Comparar cambios y monitorizar

```bash
sudo go-arpscan -I eth0 --localnet --state-file baseline.json
sudo go-arpscan -I eth0 --localnet --diff --state-file baseline.json
sudo go-arpscan -I eth0 --localnet --monitor --monitor-interval 10m
```

Diff compara el inventario guardado con un nuevo escaneo. Monitor emite un evento JSON por línea; los webhooks son opcionales y de mejor esfuerzo. La detección de anomalías del gateway depende de una línea base, no de autenticación criptográfica.

## Motores de escaneo

| | Standard | FAST (`--fast`) |
| --- | --- | --- |
| Backend | gopacket / libpcap | Linux AF_PACKET, BPF, sendmmsg (amd64) |
| Uso | Escaneo general, VLAN, LLC, PCAP | ARP Ethernet/IPv4 estándar |
| Intervalo | Por paquete | Por paquete si positivo; lotes si cero |

Las configuraciones incompatibles con FAST vuelven al motor estándar. RX_RING es experimental; TX_RING está desactivado en v1.4.0 y utiliza sendmmsg. Consulta [arquitectura](docs/ARCHITECTURE.md).

## Configuración

Los flags explícitos tienen prioridad sobre los campos admitidos de perfiles y YAML. Configuración por defecto: ~/.config/go-arpscan/config.yaml (el usuario puede cambiar con sudo). Usa --config para elegir la ruta.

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

Consulta [config.complete.yaml](config.complete.yaml) y [profiles.yaml](profiles.yaml).

## Documentación

| Guía | Contenido |
| --- | --- |
| [CLI reference](docs/CLI.md) · [CLI en español](docs/CLI.es.md) | Flags, valores por defecto, salida y restricciones |
| [Architecture](docs/ARCHITECTURE.md) | Motores, tiempos, resultados y plataformas |
| [Benchmarks](BENCHMARKS.md) | Resultados históricos y metodología |
| [Changelog](CHANGELOG.md) | Historial de versiones |
| [Roadmap](ROADMAP.md) | Trabajo pendiente |
| [Security](SECURITY.md) | Uso responsable y comunicación de vulnerabilidades |

## Desarrollo y validación

En Linux amd64 con Go, libpcap, compilador C, iproute2 y Python 3:

```bash
go vet ./...
go test ./...
go test -race ./...
make build
sudo bash run_all_tests.sh
```

La suite de integración utiliza namespaces y un enlace Ethernet virtual aislado, no la LAN. La [validación de v1.4.0](https://github.com/soyunomas/go-arpscan/actions/runs/47157152948) superó análisis estático, pruebas, detector de carreras, compilación, integración y empaquetado Debian. No se han validado exhaustivamente otras plataformas ni el rendimiento en redes reales.

## Licencia y uso responsable

[MIT](LICENSE). Inspirado en [arp-scan](https://github.com/royhills/arp-scan), de Roy Hills. Los modos activos de seguridad pueden interrumpir la conectividad; limítalos a laboratorios aislados expresamente autorizados. Consulta [SECURITY.md](SECURITY.md).
