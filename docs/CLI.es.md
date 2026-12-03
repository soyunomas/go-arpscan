# Referencia CLI

[Inicio](../README.es.md) · [English](CLI.md)

Valores por defecto de v1.4.0; consulta go-arpscan --help para tu versión.

## Objetivos

| Flag | Corto | Tipo | Por defecto | Descripción |
| --- | --- | --- | --- | --- |
| `--config` | — | path | user config | Fichero YAML |
| `--profiles` | — | path | auto | Fichero de perfiles |
| `--profile` | — | name | — | Perfil seleccionado |
| `--interface` | `-I` | name | auto | Interfaz de red |
| `--localnet` | `-l` | bool | false | Subred IPv4 local |
| `--file` | `-f` | path | — | Fichero de objetivos; - usa stdin |
| `--exclude` | — | list | — | IPv4/CIDR excluidos |
| `--exclude-file` | — | path | — | Fichero de exclusiones |
| `--exclude-broadcast` | — | bool | false | Omitir red/broadcast salvo /31 y /32 |
| `--numeric` | `-N` | bool | false | Desactivar DNS |

## Tiempos y motor

| Flag | Corto | Tipo | Por defecto | Descripción |
| --- | --- | --- | --- | --- |
| `--scan-timeout` | — | duration | auto | Límite global |
| `--host-timeout` | `-t` | duration | 500ms | Espera inicial; alias --timeout |
| `--retry` | `-r` | int | 2 | Intentos totales incluido el primero |
| `--interval` | `-i` | duration | 1ms | Intervalo mínimo entre paquetes |
| `--bandwidth` | `-B` | rate | — | Calcular intervalo según bits/s |
| `--backoff` | `-b` | float | 1.5 | Multiplicador de espera |
| `--random` | `-R` | bool | false | Barajar objetivos |
| `--randomseed` | — | int64 | 0 | Semilla no nula; cero usa la hora |
| `--fast` | — | bool | false | FAST Linux si compatible |
| `--cpuprofile` | — | path | — | Perfil CPU |

## Salida e inventario

| Flag | Corto | Tipo | Por defecto | Descripción |
| --- | --- | --- | --- | --- |
| `--quiet` | `-q` | bool | false | Solo IP/MAC; sin base de fabricantes |
| `--plain` | `-x` | bool | false | Filas sin color ni cabecera |
| `--json` | — | bool | false | Resultados y resumen JSON |
| `--csv` | — | bool | false | Registros CSV |
| `--state-file` | — | path | — | Guardar o leer instantánea |
| `--diff` | — | bool | false | Comparar escaneos |
| `--progress` | — | bool | false | Progreso en stderr |
| `--rtt` | `-D` | bool | false | Mostrar RTT en tabla |
| `--pcapsavefile` | `-W` | path | — | Capturar respuestas ARP (estándar) |
| `--ignoredups` | `-g` | bool | false | Omitir pares IP/MAC repetidos |
| `--color` | — | enum | auto | auto, on, off |
| `--ouifile` | `-O` | path | auto | Fichero IEEE OUI |
| `--iabfile` | — | path | auto | Fichero IEEE IAB |
| `--macfile` | — | path | — | Mapa de prefijos MAC |
| `--update-vendors` | — | bool | false | Actualizar fabricantes; exclusivo |

## Monitorización

| Flag | Corto | Tipo | Por defecto | Descripción |
| --- | --- | --- | --- | --- |
| `--monitor` | — | bool | false | Monitor continuo; exige localnet |
| `--monitor-interval` | — | duration | 5m | Intervalo de sondeos |
| `--monitor-removal-threshold` | — | duration | 15m | Umbral de inactividad |
| `--detect-arp-spoofing` | — | bool | false | Alertas de anomalías del gateway |
| `--monitor-gateway` | — | IPv4 | — | Gateway vigilado |
| `--webhook-url` | — | URL | — | Receptor HTTP de eventos |
| `--webhook-header` | — | list | — | Cabeceras HTTP adicionales |

## Campos de paquete y modos de laboratorio

| Flag | Corto | Tipo | Por defecto | Descripción |
| --- | --- | --- | --- | --- |
| `--arpspa` | `-s` | IPv4/string | interface IP | Dirección de protocolo origen ARP |
| `--arpsha` | `-u` | MAC | interface MAC | Dirección física origen ARP |
| `--srcaddr` | `-S` | MAC | interface MAC | MAC origen Ethernet |
| `--destaddr` | `-T` | MAC | broadcast | MAC destino Ethernet |
| `--arptha` | `-w` | MAC | zero MAC | Dirección física destino ARP |
| `--arpop` | `-o` | int | 1 | Campo de operación ARP |
| `--prototype` | `-y` | hex | 0x0806 | Campo de protocolo Ethernet |
| `--arphrd` | `-H` | int | 1 | Tipo hardware ARP |
| `--arppro` | `-p` | hex | 0x0800 | Tipo protocolo ARP |
| `--arphln` | `-a` | int | 6 | Campo de longitud hardware ARP |
| `--arppln` | `-P` | int | 4 | Campo de longitud protocolo ARP |
| `--padding` | `-A` | hex | — | Datos adicionales de trama |
| `--llc` | `-L` | bool | false | Encapsulación LLC/SNAP |
| `--vlan` | `-Q` | int | -1 | VLAN 802.1Q 0–4095; -1 desactiva |
| `--snap` | `-n` | int | 65536 | Longitud captura PCAP |
| `--detect-promisc` | — | IPv4 | — | Heurística exclusiva, no prueba de captura |
| `--spoof` | — | IPv4 | — | Modo activo de laboratorio exclusivo; exige gateway |
| `--gateway` | — | IPv4 | — | Parámetro gateway del modo activo |
| `--spoof-interval` | — | duration | 2s | Temporización del modo activo |
| `--spoof-mac-timeout` | — | duration | 3s | Espera de resolución MAC |
| `--spoof-restore-duration` | — | duration | 1s | Duración de restauración |
| `--spoof-restore-interval` | — | duration | 100ms | Intervalo de restauración |

## Generales

| Flag | Corto | Tipo | Por defecto | Descripción |
| --- | --- | --- | --- | --- |
| `--verbose` | `-v` | count | 0 | Aumentar diagnóstico repitiendo el flag |
| `--version` | `-V` | bool | false | Mostrar versión |
| `--help` | `-h` | bool | false | Mostrar ayuda |

## Restricciones y sintaxis

Solo IPv4: direcciones, CIDR, rangos inclusivos, red:máscara contigua y nombres DNS que resuelvan a IPv4. Límite: 1.048.576 objetivos únicos antes de exclusiones. Red/broadcast incluidos por defecto; --exclude-broadcast conserva /31 y /32 y no modifica rangos explícitos. Las exclusiones inválidas provocan error. Localnet excluye argumentos de objetivo y fichero. JSON/CSV/plano/quiet son mutuamente excluyentes. Diff requiere fichero de estado sin flags de formato. Monitor requiere localnet y tiene su propia salida; webhooks y detección del gateway requieren monitor. Los modos activos de laboratorio son exclusivos. Usa intervalo o ancho de banda (k/M/G decimales); el intervalo admite duraciones Go, ms enteros y microsegundos como 500u. Host timeout admite duraciones Go o ms enteros. Un timeout global vencido devuelve error. Compartir nombres de flags con arp-scan no garantiza paridad absoluta.

## Contrato de salida

Los resultados JSON contienen ip, mac, rtt_ms, vendor y status opcional. summary incluye targets, responding_ips, devices_found, conflicting_ips, conflicts y multi_ip (dos últimos opcionales). CSV: ip, mac, rtt_ms, vendor, status. Los resúmenes de texto van a stderr. Los formatos estructurados y ficheros de estado acumulan resultados; la tabla normal puede mostrar resultados en tiempo real. Comprueba el código de salida.

## Configuración y fabricantes

Los flags explícitos prevalecen sobre los campos YAML/perfil admitidos. Los perfiles se buscan en ruta explícita, directorio de trabajo, junto a config explícito y directorio de usuario. Los fabricantes priorizan /var/lib/go-arpscan y después el directorio de usuario; los ficheros ausentes pueden descargarse desde IEEE. Quiet evita la carga. Los prefijos personalizados tienen prioridad. Plantillas: [config.complete.yaml](../config.complete.yaml), [profiles.yaml](../profiles.yaml).

Los modos activos y campos avanzados pueden interrumpir redes. Limítalos a entornos aislados autorizados; consulta [SECURITY.md](../SECURITY.md).
