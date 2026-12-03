// internal/scanner/scanner.go
package scanner

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"go-arpscan/internal/oui"
	"log"
	"math"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/schollz/progressbar/v3"
)

type ScanResult struct {
	IP     string
	MAC    string
	RTT    time.Duration
	Vendor string
	Status string
}

type Config struct {
	Context context.Context // optional caller cancellation
	Interface         *net.Interface
	IPs               []net.IP
	VendorDB          *oui.VendorDB
	ScanTimeout       time.Duration
	HostTimeout       time.Duration
	Retry             int
	Interval          time.Duration
	BackoffFactor     float64
	ArpSPA            net.IP
	ArpSPADest        bool
	ArpSHA            net.HardwareAddr
	EthSrcMAC         net.HardwareAddr
	ArpOpCode         uint16
	EthDstMAC         net.HardwareAddr
	ArpTHA            net.HardwareAddr
	EthernetPrototype uint16
	ArpHardwareType   uint16
	ArpProtocolType   uint16
	ArpHardwareLen    uint8
	ArpProtocolLen    uint8
	PaddingData       []byte
	UseLLC            bool
	Verbosity         int
	PcapSaveFile      string
	VlanID            int
	Snaplen           int
	ProgressBar       *progressbar.ProgressBar
	// Fast activa el motor zero-allocation AF_PACKET (solo Linux).
	// Si las flags avanzadas no son compatibles, FastEligible devuelve false
	// y el runner cae al motor original.
	Fast bool
	// RandomSeed siembra la permutación Feistel del motor fast. 0 = fija.
	RandomSeed int64
}

// Estados atómicos
const (
	StatusPending int32 = iota
	StatusSent
	StatusReplied
)

type Target struct {
	IP       net.IP
	Status   int32 // Acceso atómico
	LastSent int64 // UnixNano, acceso atómico para RTT
}

const (
	numSenders = 50
)

// ipToKey convierte una IP a un array de 4 bytes para usar como clave de mapa sin allocs.
func ipToKey(ip net.IP) [4]byte {
	var key [4]byte
	if len(ip) == 4 {
		copy(key[:], ip)
	} else {
		copy(key[:], ip[len(ip)-4:])
	}
	return key
}

// parseARPPacket comprueba si los datos de la trama corresponden a alguno de los
// formatos de encapsulación soportados (Ethernet II, LLC/SNAP, VLAN, VLAN+LLC/SNAP).
// Devuelve el desplazamiento (offset) donde comienza la carga útil ARP, o -1 si no es válida.
func parseARPPacket(data []byte) int {
	if len(data) < 14 {
		return -1
	}

	proto := binary.BigEndian.Uint16(data[12:14])
	off := 14

	// 1. Manejo opcional de cabecera VLAN (802.1Q)
	if proto == 0x8100 {
		if len(data) < 18 {
			return -1
		}
		proto = binary.BigEndian.Uint16(data[16:18])
		off = 18
	}

	// 2. Formato Ethernet II Estándar
	if proto == 0x0806 {
		if len(data) >= off+28 {
			return off
		}
		return -1
	}

	// 3. Formato 802.3 LLC/SNAP (EtherType <= 1500 indica longitud)
	if proto <= 1500 {
		if len(data) < off+3+5+28 {
			return -1
		}
		// Decodificación de LLC: DSAP (0xAA), SSAP (0xAA), Control (0x03)
		if proto < 36 || int(proto) > len(data)-off { return -1 }
		if data[off] == 0xAA && data[off+1] == 0xAA && data[off+2] == 0x03 && data[off+3] == 0 && data[off+4] == 0 && data[off+5] == 0 {
			// Decodificación de SNAP: OUI (3 bytes), Protocolo (2 bytes)
			snapProto := binary.BigEndian.Uint16(data[off+6 : off+8])
			if snapProto == 0x0806 { // SNAP ARP
				return off + 8
			}
		}
	}

	return -1
}

func sleepUntil(deadline time.Time, ctx context.Context) {
	d := time.Until(deadline)
	if d <= 0 {
		return
	}
	if d < 100*time.Microsecond {
		// Busy-wait with yields. Zero allocations.
		for time.Now().Before(deadline) {
			if ctx.Err() != nil { return }
			runtime.Gosched()
		}
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// ScanStream delivers results and a single terminal error (nil on success).
// Drain Results before reading Done. A caller that stops consuming can cancel
// Config.Context; ScanTimeout also bounds blocked publication.
type ScanStream struct {
	Results <-chan ScanResult
	Done <-chan error
}

var errScanComplete = errors.New("scan complete")

func scanContext(cfg *Config) (context.Context, context.CancelCauseFunc, context.CancelFunc) {
	parent := cfg.Context
	if parent == nil { parent = context.Background() }
	deadline, stop := context.WithTimeout(parent, cfg.ScanTimeout)
	ctx, cancel := context.WithCancelCause(deadline)
	return ctx, cancel, stop
}

func scanError(ctx context.Context) error {
	err := context.Cause(ctx)
	if errors.Is(err, errScanComplete) { return nil }
	return err
}

func emitResult(ctx context.Context, results chan<- ScanResult, result ScanResult) bool {
	select {
	case results <- result:
		return true
	case <-ctx.Done():
		return false
	}
}

// Fixed Ethernet/IPv4 offsets are valid only for this ARP layout.
func validARPLayout(data []byte, off int) bool {
	return off >= 0 && len(data) >= off+28 &&
		binary.BigEndian.Uint16(data[off:off+2]) == 1 &&
		binary.BigEndian.Uint16(data[off+2:off+4]) == 0x0800 &&
		data[off+4] == 6 && data[off+5] == 4
}

func validateScan(cfg *Config) error {
	if cfg == nil || cfg.Interface == nil { return fmt.Errorf("scan: missing interface") }
	if len(cfg.Interface.HardwareAddr) != 6 { return fmt.Errorf("scan: interface %s has no Ethernet MAC", cfg.Interface.Name) }
	if len(cfg.IPs) == 0 { return fmt.Errorf("scan: no targets") }
	for _, ip := range cfg.IPs {
		if ip.To4() == nil { return fmt.Errorf("scan: non-IPv4 target %v", ip) }
	}
	if cfg.ScanTimeout <= 0 || cfg.HostTimeout <= 0 || cfg.Retry < 1 || cfg.Interval < 0 ||
		cfg.BackoffFactor <= 0 || math.IsNaN(cfg.BackoffFactor) || math.IsInf(cfg.BackoffFactor, 0) {
		return fmt.Errorf("scan: invalid timing configuration")
	}
	if cfg.Retry > 1000 || float64(cfg.HostTimeout)*math.Pow(cfg.BackoffFactor,float64(cfg.Retry-1)) >= float64(math.MaxInt64) { return fmt.Errorf("scan: retry timeout overflow") }
	if cfg.Snaplen < 42 { return fmt.Errorf("scan: capture length must be at least 42 bytes") }
	if cfg.ArpSPA != nil && cfg.ArpSPA.To4() == nil { return fmt.Errorf("scan: invalid source IPv4 address") }
	return nil
}

func StartScan(cfg *Config) (*ScanStream, error) {
	if err := validateScan(cfg); err != nil { return nil, err }
	ifaceIPNet, err := GetSrcIPNet(cfg.Interface)
	if err != nil { return nil, err }
	ifaceIPv4 := ifaceIPNet.IP.To4()
	if ifaceIPv4 == nil { return nil, fmt.Errorf("scan: interface has no IPv4 address") }
	// Timeout corto (10ms) para evitar bloqueo de goroutine al salir
	handle, err := pcap.OpenLive(cfg.Interface.Name, int32(cfg.Snaplen), true, 10*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("could not open pcap handle: %w", err)
	}

	// Filtro BPF expandido para capturar respuestas encapsuladas en LLC/SNAP y/o VLANs
	bpfFilter := "arp or (ether[12:2] <= 1500 and ether[14:2] == 0xaaaa) or (vlan and (arp or (ether[16:2] <= 1500 and ether[18:2] == 0xaaaa)))"
	if cfg.VlanID >= 0 {
		bpfFilter = fmt.Sprintf("vlan %d and (arp or (ether[16:2] <= 1500 and ether[18:2] == 0xaaaa))", cfg.VlanID)
	}
	if cfg.Verbosity >= 2 {
		log.Printf("Setting pcap BPF filter: %q", bpfFilter)
	}
	if err := handle.SetBPFFilter(bpfFilter); err != nil {
		handle.Close()
		return nil, fmt.Errorf("could not set BPF filter: %w", err)
	}

	results := make(chan ScanResult, 100)
	done := make(chan error, 1)
	var pcapWriter *pcapgo.Writer
	var captureFile *os.File
	if cfg.PcapSaveFile != "" {
		captureFile, err = os.Create(cfg.PcapSaveFile)
		if err != nil { handle.Close(); return nil, fmt.Errorf("create pcap file: %w", err) }
		pcapWriter = pcapgo.NewWriter(captureFile)
		if err := pcapWriter.WriteFileHeader(uint32(cfg.Snaplen), handle.LinkType()); err != nil {
			captureFile.Close(); handle.Close()
			return nil, fmt.Errorf("write pcap header: %w", err)
		}
	}
	ctx, cancel, stopTimeout := scanContext(cfg)

	go func() {
		defer stopTimeout()
		defer handle.Close()
		targets := make(map[[4]byte]*Target, len(cfg.IPs))
		targetList := make([]*Target, 0, len(cfg.IPs))
		for _, ip := range cfg.IPs {
			key := ipToKey(ip.To4())
			if _, exists := targets[key]; exists { continue }
			t := &Target{IP: ip.To4(), Status: StatusPending}
			targets[key] = t
			targetList = append(targetList, t)
		}
		pendingTargets := int64(len(targetList))
		var wgListener sync.WaitGroup
		wgListener.Add(1)
		go listener(ctx, &wgListener, handle, cfg, targets, results, pcapWriter, &pendingTargets, cancel, ifaceIPv4)
		defer func() {
			cancel(errScanComplete)
			wgListener.Wait()
			err := scanError(ctx)
			if captureFile != nil {
				if closeErr := captureFile.Close(); err == nil && closeErr != nil { err = closeErr }
			}
			close(results)
			done <- err
			close(done)
		}()

		packetBuilder := newStandardPacketBuilder(handle, cfg.Interface, cfg)

		nextPacketTime := time.Now()

	main_loop:
		for pass := 0; pass < cfg.Retry; pass++ {
			if cfg.ProgressBar != nil {
				msg := "Probing..."
				if cfg.Retry > 1 {
					msg = fmt.Sprintf("Pass %d/%d: Probing...", pass+1, cfg.Retry)
				}
				cfg.ProgressBar.Describe(msg)
			}

			for _, t := range targetList {
				if atomic.LoadInt32(&t.Status) == StatusReplied {
					continue
				}

				now := time.Now()
				if now.Before(nextPacketTime) {
					sleepUntil(nextPacketTime, ctx)
				}

				select {
				case <-ctx.Done():
					break main_loop
				default:
				}

				atomic.CompareAndSwapInt32(&t.Status, StatusPending, StatusSent)
				atomic.StoreInt64(&t.LastSent, time.Now().UnixNano())

				dstIPv4 := t.IP.To4()
				if dstIPv4 != nil {
					var sourceIP net.IP
					if cfg.ArpSPADest {
						sourceIP = dstIPv4
					} else if cfg.ArpSPA != nil {
						sourceIP = cfg.ArpSPA.To4()
					} else {
						sourceIP = ifaceIPv4
					}

					if cfg.Verbosity >= 2 {
						log.Printf("Sending ARP to %d.%d.%d.%d from %d.%d.%d.%d",
							dstIPv4[0], dstIPv4[1], dstIPv4[2], dstIPv4[3],
							sourceIP[0], sourceIP[1], sourceIP[2], sourceIP[3])
					}
					if err := packetBuilder.send(sourceIP, dstIPv4); err != nil { cancel(fmt.Errorf("send ARP: %w", err)); return }
					if cfg.ProgressBar != nil {
						cfg.ProgressBar.Add(1)
					}
				}

				nextPacketTime = time.Now().Add(cfg.Interval)
			}

			remaining := atomic.LoadInt64(&pendingTargets)
			if cfg.Verbosity >= 1 {
				log.Printf("End of pass %d. Hosts remaining: %d", pass+1, remaining)
			}

			currentHostTimeout := float64(cfg.HostTimeout)
			for i := 0; i < pass; i++ {
				currentHostTimeout *= cfg.BackoffFactor
			}

			// Esperamos el timeout del host.
			timeoutCh := time.After(time.Duration(currentHostTimeout))

			select {
			case <-timeoutCh:
				if atomic.LoadInt64(&pendingTargets) <= 0 {
					break main_loop
				}
			case <-ctx.Done():
				break main_loop
			}
		}

	}()

	return &ScanStream{Results: results, Done: done}, nil
}

type standardPacketBuilder struct {
	handle *pcap.Handle
	cfg    *Config
	buf    gopacket.SerializeBuffer
	opts   gopacket.SerializeOptions

	broadcastMAC [6]byte
	zeroMAC      [6]byte
	snapOUI      [3]byte
	sourceIP     [net.IPv4len]byte
	targetIP     [net.IPv4len]byte

	eth   layers.Ethernet
	arp   layers.ARP
	llc   layers.LLC
	snap  layers.SNAP
	dot1q layers.Dot1Q

	layers     [6]gopacket.SerializableLayer
	layerCount int
}

func newStandardPacketBuilder(handle *pcap.Handle, iface *net.Interface, cfg *Config) *standardPacketBuilder {
	b := &standardPacketBuilder{
		handle:       handle,
		cfg:          cfg,
		buf:          gopacket.NewSerializeBuffer(),
		opts:         gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		broadcastMAC: [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		llc:          layers.LLC{DSAP: 0xAA, SSAP: 0xAA, Control: 0x03},
	}

	sourceEthMAC := iface.HardwareAddr
	if cfg.EthSrcMAC != nil {
		sourceEthMAC = cfg.EthSrcMAC
	}
	destinationEthMAC := net.HardwareAddr(b.broadcastMAC[:])
	if cfg.EthDstMAC != nil {
		destinationEthMAC = cfg.EthDstMAC
	}
	sourceArpSHA := iface.HardwareAddr
	if cfg.ArpSHA != nil {
		sourceArpSHA = cfg.ArpSHA
	}
	destinationArpTHA := b.zeroMAC[:]
	if cfg.ArpTHA != nil {
		destinationArpTHA = []byte(cfg.ArpTHA)
	}

	b.eth = layers.Ethernet{
		SrcMAC:       sourceEthMAC,
		DstMAC:       destinationEthMAC,
		EthernetType: layers.EthernetType(cfg.EthernetPrototype),
	}
	b.arp = layers.ARP{
		AddrType:          layers.LinkType(cfg.ArpHardwareType),
		Protocol:          layers.EthernetType(cfg.ArpProtocolType),
		HwAddressSize:     cfg.ArpHardwareLen,
		ProtAddressSize:   cfg.ArpProtocolLen,
		Operation:         cfg.ArpOpCode,
		SourceHwAddress:   []byte(sourceArpSHA),
		SourceProtAddress: b.sourceIP[:],
		DstHwAddress:      destinationArpTHA,
		DstProtAddress:    b.targetIP[:],
	}
	b.snap = layers.SNAP{
		OrganizationalCode: b.snapOUI[:],
		Type:               layers.EthernetType(cfg.EthernetPrototype),
	}

	if cfg.UseLLC {
		if cfg.VlanID >= 0 {
			b.eth.EthernetType = layers.EthernetTypeDot1Q
			b.dot1q = layers.Dot1Q{VLANIdentifier: uint16(cfg.VlanID)}
			b.addLayer(&b.eth)
			b.addLayer(&b.dot1q)
			b.addLayer(&b.llc)
			b.addLayer(&b.snap)
			b.addLayer(&b.arp)
		} else {
			b.addLayer(&b.eth)
			b.addLayer(&b.llc)
			b.addLayer(&b.snap)
			b.addLayer(&b.arp)
		}
	} else {
		if cfg.VlanID >= 0 {
			b.eth.EthernetType = layers.EthernetTypeDot1Q
			b.dot1q = layers.Dot1Q{VLANIdentifier: uint16(cfg.VlanID), Type: layers.EthernetType(cfg.EthernetPrototype)}
			b.addLayer(&b.eth)
			b.addLayer(&b.dot1q)
			b.addLayer(&b.arp)
		} else {
			b.addLayer(&b.eth)
			b.addLayer(&b.arp)
		}
	}
	if len(cfg.PaddingData) > 0 {
		b.addLayer(gopacket.Payload(cfg.PaddingData))
	}

	return b
}

func (b *standardPacketBuilder) addLayer(layer gopacket.SerializableLayer) {
	b.layers[b.layerCount] = layer
	b.layerCount++
}

func (b *standardPacketBuilder) send(srcIP, dstIP net.IP) error {
	packetData, err := b.serialize(srcIP, dstIP)
	if err != nil { return err }
	return b.handle.WritePacketData(packetData)
}

func (b *standardPacketBuilder) serialize(srcIP, dstIP net.IP) ([]byte, error) {
	copy(b.sourceIP[:], srcIP.To4())
	copy(b.targetIP[:], dstIP.To4())

	b.buf.Clear()
	if err := gopacket.SerializeLayers(b.buf, b.opts, b.layers[:b.layerCount]...); err != nil {
		return nil, err
	}
	packet := b.buf.Bytes()
	arpOff := 14
	if b.cfg.VlanID >= 0 { arpOff += 4 }
	if b.cfg.UseLLC {
		length := 36 + len(b.cfg.PaddingData)
		if length > 1500 { return nil, fmt.Errorf("LLC payload exceeds 1500 bytes") }
		binary.BigEndian.PutUint16(packet[arpOff-2:arpOff], uint16(length))
		arpOff += 8
	}
	// gopacket FixLengths normalizes ARP sizes; preserve requested wire values.
	packet[arpOff+4], packet[arpOff+5] = b.cfg.ArpHardwareLen, b.cfg.ArpProtocolLen
	return packet, nil
}

// listener recibe paquetes utilizando el parser manual multi-formato de alto rendimiento.
func listener(ctx context.Context, wg *sync.WaitGroup, handle *pcap.Handle, cfg *Config, targets map[[4]byte]*Target, results chan<- ScanResult, pcapWriter *pcapgo.Writer, pendingTargets *int64, cancel context.CancelCauseFunc, ifaceIPv4 net.IP) {
	defer wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		default:
			data, ci, err := handle.ReadPacketData()
			if err != nil {
				if err == pcap.NextErrorTimeoutExpired {
					continue
				}
				cancel(fmt.Errorf("read pcap: %w", err))
				return
			}

			// Decodificación manual rápida de cabeceras de encapsulación
			arpOff := parseARPPacket(data)
			if !validARPLayout(data, arpOff) {
				continue
			}

			// Extracción de campos clave del payload ARP de 28 bytes
			arpOp := binary.BigEndian.Uint16(data[arpOff+6 : arpOff+8])
			arpSHA := data[arpOff+8 : arpOff+14]
			arpSPA := data[arpOff+14 : arpOff+18]

			// Guardar respuestas ARP Reply válidas si está configurado el pcapWriter
			if arpOp == 2 && pcapWriter != nil { // 2 = ARP Reply
				if err := pcapWriter.WritePacket(ci, data); err != nil {
					cancel(fmt.Errorf("write pcap packet: %w", err)); return
				}
			}

			// Descartar si no es un ARP Reply o si es un reflejo de nuestra propia interfaz
			if arpOp != 2 || bytes.Equal(cfg.Interface.HardwareAddr, arpSHA) {
				continue
			}

			sha := cfg.Interface.HardwareAddr
			if cfg.ArpSHA != nil { sha = cfg.ArpSHA }
			spa := ifaceIPv4
			if cfg.ArpSPA != nil { spa = cfg.ArpSPA.To4() }
			if cfg.ArpSPADest { spa = arpSPA }
			if !bytes.Equal(data[arpOff+18:arpOff+24], sha) || !bytes.Equal(data[arpOff+24:arpOff+28], spa) { continue }
			key := ipToKey(arpSPA)
			target, found := targets[key]
			if !found {
				if cfg.Verbosity >= 1 {
					log.Printf("Received reply from unknown target: %s", net.IP(arpSPA))
				}
				continue
			}

			srcIPStr := target.IP.String()
			srcMACStr := net.HardwareAddr(arpSHA).String()

			if cfg.Verbosity >= 2 {
				log.Printf("Received ARP Reply from %s [%s]", srcIPStr, srcMACStr)
			}

			var rtt time.Duration
			sentTime := atomic.LoadInt64(&target.LastSent)
			if sentTime == 0 { continue } // unsolicited reply before our probe
			rtt = time.Since(time.Unix(0, sentTime))

			if atomic.CompareAndSwapInt32(&target.Status, StatusSent, StatusReplied) {
				atomic.AddInt64(pendingTargets, -1)
				if cfg.Verbosity >= 2 {
					log.Printf("Target %s replied. RTT: %v", srcIPStr, rtt)
				}
			}

			var vendor string
			if cfg.VendorDB != nil { vendor = cfg.VendorDB.Lookup(srcMACStr) }
			if !emitResult(ctx, results, ScanResult{IP: srcIPStr, MAC: srcMACStr, RTT: rtt, Vendor: vendor}) { return }
		}
	}
}

func GetSrcIPNet(iface *net.Interface) (*net.IPNet, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				return ipnet, nil
			}
		}
	}
	return nil, fmt.Errorf("no IPv4 address found on interface %s", iface.Name)
}
