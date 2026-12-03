// internal/runner/mode_monitor.go
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go-arpscan/internal/scanner"
	"go-arpscan/internal/formatter"
	"io"
	"log"
	"net"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// HostState representa el estado conocido de un host en el modo monitor.
type HostState int

const (
	HostStateActive   HostState = iota // El host ha sido visto recientemente.
	HostStateInactive                  // El host no respondió al último sondeo.
)

// monitorHostInfo almacena el estado completo de un host monitorizado.
type monitorHostInfo struct {
	MAC      string
	Vendor   string
	State    HostState
	LastSeen time.Time
}

// <<< INICIO: CONSTANTES Y STRUCT DE EVENTOS MEJORADAS >>>
const (
	EventNewHost              = "NEW_HOST"
	EventHostReturned         = "HOST_RETURNED"
	EventHostInactive         = "HOST_INACTIVE"
	EventIPConflict           = "IP_CONFLICT"
	EventHostRemoved          = "HOST_REMOVED"
	EventGatewaySpoofDetected = "GATEWAY_SPOOF_DETECTED"
)

// MonitorEvent define la estructura de un evento de red para la salida JSON.
type MonitorEvent struct {
	Timestamp     string `json:"timestamp"`
	Event         string `json:"event"`
	IP            string `json:"ip"`
	MAC           string `json:"mac"`
	Vendor        string `json:"vendor"`
	Notes         string `json:"notes,omitempty"`
	Severity      string `json:"severity,omitempty"`
	LegitimateMAC string `json:"legitimate_mac,omitempty"`
	AttackerMAC   string `json:"attacker_mac,omitempty"`
}

// <<< FIN: CONSTANTES Y STRUCT DE EVENTOS MEJORADAS >>>

// dispatchEvent gestiona el envío de un evento tanto a la salida estándar como a un webhook.
func (r *Runner) dispatchEvent(event MonitorEvent) {
	// 1. Rellenar el timestamp
	event.Timestamp = time.Now().UTC().Format(time.RFC3339)

	// 2. Serializar a JSON y mostrar en la salida estándar
	jsonData, err := json.Marshal(event)
	if err != nil {
		log.Printf("Error serializing monitor event to JSON: %v", err)
		return
	}
	fmt.Println(string(jsonData))

	// 3. Enviar a webhook de forma asíncrona si está configurado
	if r.cfg.WebhookURL != "" {
		select {
		case r.webhookSlots <- struct{}{}:
			go func(){ defer func(){ <-r.webhookSlots }(); r.sendWebhook(jsonData) }()
		default:
			log.Print("WARNING (Webhook): concurrency limit reached; event remains available on stdout")
		}
	}
}

// sendWebhook envía el payload de un evento a la URL configurada.
func (r *Runner) sendWebhook(payload []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.WebhookURL, bytes.NewBuffer(payload))
	if err != nil {
		log.Printf("WARNING (Webhook): Error creating request: %v", err)
		return
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "go-arpscan-monitor")

	for _, h := range r.cfg.WebhookHeaders {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			req.Header.Set(key, value)
		} else {
			log.Printf("WARNING (Webhook): Ignoring malformed header: %s", h)
		}
	}

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("WARNING (Webhook): Error sending request to %s: %v", r.cfg.WebhookURL, err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("WARNING (Webhook): Non-success response (status %d) from %s", resp.StatusCode, r.cfg.WebhookURL)
	}
}

// runMonitorMode es el punto de entrada para la lógica de monitorización continua.
func (r *Runner) runMonitorMode() error {
	log.Printf("Starting monitor mode on interface %s. Press Ctrl+C to exit.", r.scanConfig.Interface.Name)
	knownHosts := make(map[string]*monitorHostInfo) // Usamos punteros para poder modificar in-place.
	arpPackets := make(chan *layers.ARP, 256)
	r.webhookSlots = make(chan struct{}, 8)
	if r.cfg.MonitorInterval <= 0 { return fmt.Errorf("monitor interval must be positive") }

	// <<< INICIO: VARIABLES PARA DETECCIÓN DE SPOOFING >>>
	var monitoredGatewayIP net.IP
	var monitoredGatewayMAC net.HardwareAddr
	// <<< FIN: VARIABLES PARA DETECCIÓN DE SPOOFING >>>

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	r.scanConfig.Context = ctx

	// Iniciar la escucha pasiva
	go r.passiveARPListener(ctx, arpPackets)

	// Realizar un escaneo inicial para establecer la línea base
	log.Println("Running initial scan to establish network baseline...")
	initialScan, err := r.runScanAndCollect()
	if err != nil { return err }
	for _, result := range initialScan.Results {
		info := &monitorHostInfo{
			MAC:      result.MAC,
			Vendor:   result.Vendor,
			State:    HostStateActive,
			LastSeen: time.Now(),
		}
		if _, exists := knownHosts[result.IP]; exists { continue }
		knownHosts[result.IP] = info
		r.dispatchEvent(MonitorEvent{Event: EventNewHost, IP: result.IP, MAC: info.MAC, Vendor: info.Vendor})
	}

	// <<< INICIO: LÓGICA DE LÍNEA BASE PARA EL GATEWAY >>>
	if r.cfg.DetectArpSpoofing {
		monitoredGatewayIP = net.ParseIP(r.cfg.MonitorGatewayIP)
		if monitoredGatewayIP.To4()==nil { return fmt.Errorf("invalid monitor gateway IPv4") }
		if gwInfo, found := knownHosts[monitoredGatewayIP.String()]; found {
			for _, result := range initialScan.Results { if result.IP == monitoredGatewayIP.String() && result.MAC != gwInfo.MAC { return fmt.Errorf("ambiguous gateway MAC in initial scan") } }
			var err error
			monitoredGatewayMAC, err = net.ParseMAC(gwInfo.MAC)
			if err != nil {
				return fmt.Errorf("could not parse gateway MAC %q during initialization", gwInfo.MAC)
			}
			log.Printf("ARP spoofing protection enabled for gateway %s -> %s", monitoredGatewayIP, monitoredGatewayMAC)
		} else {
			return fmt.Errorf("gateway %s was not found in the initial scan", r.cfg.MonitorGatewayIP)
		}
	}
	// <<< FIN: LÓGICA DE LÍNEA BASE PARA EL GATEWAY >>>

	formatter.PrintCounts(initialScan.Counts)
	log.Printf("Baseline established. %d active hosts detected. Starting continuous monitoring.", len(knownHosts))

	ticker := time.NewTicker(r.cfg.MonitorInterval)
	defer ticker.Stop()

	// Bucle principal del monitor
	for {
		select {
		case <-ctx.Done():
			return nil

		case arpPacket, ok := <-arpPackets:
			if !ok { if ctx.Err()!=nil { return nil }; return fmt.Errorf("passive ARP listener stopped") }
			srcIP := net.IP(arpPacket.SourceProtAddress)
			srcIPStr := srcIP.String()
			srcMAC := net.HardwareAddr(arpPacket.SourceHwAddress)
			srcMACStr := srcMAC.String()

			// <<< INICIO: HEURÍSTICA DE DETECCIÓN PASIVA >>>
			if r.cfg.DetectArpSpoofing && monitoredGatewayIP.Equal(srcIP) && !bytes.Equal(monitoredGatewayMAC, srcMAC) {
				attackerVendor := r.scanConfig.VendorDB.Lookup(srcMACStr)
				r.dispatchEvent(MonitorEvent{
					Event:         EventGatewaySpoofDetected,
					Severity:      "CRITICAL",
					IP:            srcIPStr,
					MAC:           srcMACStr, // MAC del paquete, que es la del atacante
					Vendor:        attackerVendor,
					Notes:         "Detected passive ARP announcement for the gateway from an unauthorized MAC.",
					LegitimateMAC: monitoredGatewayMAC.String(),
					AttackerMAC:   srcMACStr,
				})
				continue // keep the established gateway baseline
			}
			// <<< FIN: HEURÍSTICA DE DETECCIÓN PASIVA >>>

			if knownInfo, ok := knownHosts[srcIPStr]; ok {
				// El host es conocido, actualizamos su estado.
				knownInfo.LastSeen = time.Now()
				if knownInfo.MAC != srcMACStr {
					oldMAC := knownInfo.MAC
					knownInfo.MAC = srcMACStr
					knownInfo.Vendor = r.scanConfig.VendorDB.Lookup(srcMACStr)
					r.dispatchEvent(MonitorEvent{
						Event:  EventIPConflict,
						IP:     srcIPStr,
						MAC:    knownInfo.MAC,
						Vendor: knownInfo.Vendor,
						Notes:  fmt.Sprintf("MAC changed from %s to %s (seen passively).", oldMAC, srcMACStr),
					})
				}
				if knownInfo.State == HostStateInactive {
					knownInfo.State = HostStateActive
					r.dispatchEvent(MonitorEvent{Event: EventHostReturned, IP: srcIPStr, MAC: knownInfo.MAC, Vendor: knownInfo.Vendor, Notes: "Seen passively."})
				}
			} else {
				// El host es completamente nuevo.
				info := &monitorHostInfo{
					MAC:      srcMACStr,
					Vendor:   r.scanConfig.VendorDB.Lookup(srcMACStr),
					State:    HostStateActive,
					LastSeen: time.Now(),
				}
				knownHosts[srcIPStr] = info
				r.dispatchEvent(MonitorEvent{Event: EventNewHost, IP: srcIPStr, MAC: info.MAC, Vendor: info.Vendor, Notes: "Detected passively."})
			}

		case <-ticker.C:
			log.Printf("Starting periodic active probe (interval: %v)...", r.cfg.MonitorInterval)
			activeScan, err := r.runScanAndCollect()
			if err != nil { if ctx.Err()!=nil { return nil }; return err }
			currentScanHosts := make(map[string]scanner.ScanResult)
			for _, result := range activeScan.Results {
				currentScanHosts[result.IP] = result
			}

			// Actualizar estado de hosts conocidos basado en el sondeo
			for ip, knownInfo := range knownHosts {
				if newInfo, responded := currentScanHosts[ip]; responded {
					// <<< INICIO: HEURÍSTICA DE DETECCIÓN ACTIVA >>>
					if r.cfg.DetectArpSpoofing && ip == monitoredGatewayIP.String() && knownInfo.MAC != newInfo.MAC {
						attackerVendor := r.scanConfig.VendorDB.Lookup(newInfo.MAC)
						r.dispatchEvent(MonitorEvent{
							Event:         EventGatewaySpoofDetected,
							Severity:      "CRITICAL",
							IP:            ip,
							MAC:           newInfo.MAC,
							Vendor:        attackerVendor,
							Notes:         "Detected gateway ARP reply from an unauthorized MAC during active probing.",
							LegitimateMAC: monitoredGatewayMAC.String(),
							AttackerMAC:   newInfo.MAC,
						})
						// No actualizamos la MAC del gateway en nuestro estado, mantenemos la legítima.
					}
					// <<< FIN: HEURÍSTICA DE DETECCIÓN ACTIVA >>>

					knownInfo.LastSeen = time.Now()
					if knownInfo.MAC != newInfo.MAC && ip != monitoredGatewayIP.String() { // Solo actualiza si no es el gateway protegido
						oldMAC := knownInfo.MAC
						knownInfo.MAC = newInfo.MAC
						knownInfo.Vendor = newInfo.Vendor
						r.dispatchEvent(MonitorEvent{
							Event:  EventIPConflict,
							IP:     ip,
							MAC:    newInfo.MAC,
							Vendor: newInfo.Vendor,
							Notes:  fmt.Sprintf("MAC changed from %s to %s (detected during active probing).", oldMAC, newInfo.MAC),
						})
					}
					if knownInfo.State == HostStateInactive {
						knownInfo.State = HostStateActive
						r.dispatchEvent(MonitorEvent{Event: EventHostReturned, IP: ip, MAC: knownInfo.MAC, Vendor: knownInfo.Vendor, Notes: "Responded to active probe."})
					}
				} else { // No respondió
					if knownInfo.State == HostStateActive {
						knownInfo.State = HostStateInactive
						r.dispatchEvent(MonitorEvent{Event: EventHostInactive, IP: ip, MAC: knownInfo.MAC, Vendor: knownInfo.Vendor, Notes: "Did not respond to active probe."})
					}
				}
			}

			// Purgar hosts que han estado inactivos demasiado tiempo
			for ip, knownInfo := range knownHosts {
				if knownInfo.State == HostStateInactive && time.Since(knownInfo.LastSeen) > r.cfg.MonitorRemovalThreshold {
					r.dispatchEvent(MonitorEvent{Event: EventHostRemoved, IP: ip, MAC: knownInfo.MAC, Vendor: knownInfo.Vendor, Notes: fmt.Sprintf("Inactive for more than %v.", r.cfg.MonitorRemovalThreshold)})
					delete(knownHosts, ip)
				}
			}

			// Añadir nuevos hosts descubiertos en el sondeo activo
			for ip, newInfo := range currentScanHosts {
				if _, isKnown := knownHosts[ip]; !isKnown {
					info := &monitorHostInfo{
						MAC:      newInfo.MAC,
						Vendor:   newInfo.Vendor,
						State:    HostStateActive,
						LastSeen: time.Now(),
					}
					knownHosts[ip] = info
					r.dispatchEvent(MonitorEvent{Event: EventNewHost, IP: ip, MAC: info.MAC, Vendor: info.Vendor, Notes: "Detected during active probe."})
				}
			}
			formatter.PrintCounts(activeScan.Counts)
			log.Println("Active probe completed.")
		}
	}
}

// passiveARPListener escucha pasivamente el tráfico ARP y envía los paquetes a un canal.
func (r *Runner) passiveARPListener(ctx context.Context, arpChannel chan<- *layers.ARP) {
	defer close(arpChannel)
	handle, err := pcap.OpenLive(r.scanConfig.Interface.Name, 65535, true, 100*time.Millisecond)
	if err != nil {
		log.Printf("Critical error in passive listener: could not open pcap: %v", err)
		return
	}
	defer handle.Close()

	if err := handle.SetBPFFilter("arp"); err != nil {
		log.Printf("Critical error in passive listener: could not set BPF filter: %v", err)
		return
	}

	for ctx.Err() == nil {
		data, _, err := handle.ReadPacketData()
		if err == pcap.NextErrorTimeoutExpired { continue }
		if err != nil { log.Printf("passive ARP read: %v", err); return }
		packet := gopacket.NewPacket(data, handle.LinkType(), gopacket.Default)
		arp, ok := packet.Layer(layers.LayerTypeARP).(*layers.ARP)
		if !ok || arp.AddrType != layers.LinkTypeEthernet || arp.Protocol != layers.EthernetTypeIPv4 ||
			arp.HwAddressSize != 6 || arp.ProtAddressSize != 4 ||
			(arp.Operation != 1 && arp.Operation != 2) ||
			bytes.Equal(arp.SourceHwAddress, r.scanConfig.Interface.HardwareAddr) { continue }
		select {
		case arpChannel <- arp:
		case <-ctx.Done(): return
		}
	}
}
