package network

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// MaxTargets bounds memory use before expanding address ranges.
const MaxTargets = 1 << 20

func ipv4Number(ip net.IP) uint64 { return uint64(binary.BigEndian.Uint32(ip.To4())) }
func ipv4Address(n uint64) net.IP { return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)) }

// ResolveTargets accepts IPv4 addresses, CIDRs, network:mask, ranges and DNS names.
func ResolveTargets(targets []string, numeric bool, excludeBroadcast bool) ([]net.IP, error) {
	seen := make(map[uint64]struct{})
	add := func(start, end uint64) error {
		if end < start || end-start+1 > MaxTargets {
			return fmt.Errorf("invalid or oversized IPv4 range (limit %d)", MaxTargets)
		}
		for n := start; n <= end; n++ {
			seen[n] = struct{}{}
			if len(seen) > MaxTargets {
				return fmt.Errorf("target limit exceeded (%d)", MaxTargets)
			}
		}
		return nil
	}
	for _, raw := range targets {
		target := strings.TrimSpace(raw)
		if ip := net.ParseIP(target); ip != nil {
			if ip.To4() == nil { return nil, fmt.Errorf("ARP requires IPv4: %q", target) }
			if err := add(ipv4Number(ip), ipv4Number(ip)); err != nil { return nil, err }
			continue
		}
		if strings.Contains(target, "/") || strings.Contains(target, ":") {
			var subnet *net.IPNet
			if strings.Contains(target, "/") {
				_, n, err := net.ParseCIDR(target)
				if err != nil { return nil, fmt.Errorf("invalid CIDR %q: %w", target, err) }
				subnet = n
			} else {
				a, b, ok := strings.Cut(target, ":")
				ip, mask := net.ParseIP(a).To4(), net.ParseIP(b).To4()
				if !ok || ip == nil || mask == nil { return nil, fmt.Errorf("invalid IPv4 network:mask %q", target) }
				subnet = &net.IPNet{IP: ip, Mask: net.IPMask(mask)}
			}
			start, end, err := subnetBounds(subnet, excludeBroadcast)
			if err != nil { return nil, fmt.Errorf("%q: %w", target, err) }
			if err := add(start, end); err != nil { return nil, err }
			continue
		}
		if a, b, ok := strings.Cut(target, "-"); ok {
			start, end := net.ParseIP(a), net.ParseIP(b)
			if start != nil || end != nil {
				if start.To4() == nil || end.To4() == nil { return nil, fmt.Errorf("invalid IPv4 range %q", target) }
				if err := add(ipv4Number(start), ipv4Number(end)); err != nil { return nil, err }
				continue
			}
		}
		if numeric { return nil, fmt.Errorf("invalid numeric target %q", target) }
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", target)
		cancel()
		if err != nil || len(ips) == 0 { return nil, fmt.Errorf("could not resolve IPv4 target %q: %v", target, err) }
		for _, ip := range ips {
			if err := add(ipv4Number(ip), ipv4Number(ip)); err != nil { return nil, err }
		}
	}
	ordered := make([]uint64, 0, len(seen))
	for ip := range seen { ordered = append(ordered, ip) }
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	result := make([]net.IP, 0, len(ordered))
	for _, ip := range ordered { result = append(result, ipv4Address(ip)) }
	return result, nil
}

func subnetBounds(cidr *net.IPNet, excludeBroadcast bool) (uint64, uint64, error) {
	if cidr == nil || cidr.IP.To4() == nil { return 0, 0, errors.New("IPv4 subnet required") }
	ones, bits := cidr.Mask.Size()
	if bits != 32 { return 0, 0, errors.New("non-contiguous or non-IPv4 mask") }
	count := uint64(1) << uint(32-ones)
	if count > MaxTargets { return 0, 0, fmt.Errorf("subnet exceeds %d target limit", MaxTargets) }
	start := ipv4Number(cidr.IP.Mask(cidr.Mask))
	end := start + count - 1
	if excludeBroadcast && count > 2 { start++; end-- }
	return start, end, nil
}

func GetIPs(cidr *net.IPNet, excludeBroadcast bool) ([]net.IP, error) {
	start, end, err := subnetBounds(cidr, excludeBroadcast)
	if err != nil { return nil, err }
	ips := make([]net.IP, 0, int(end-start+1))
	for n := start; n <= end; n++ { ips = append(ips, ipv4Address(n)) }
	return ips, nil
}

func GetInterfaceByName(name string) (*net.Interface, *net.IPNet, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil, fmt.Errorf("could not find interface %q: %w", name, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("could not get addresses for interface %q: %w", name, err)
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return iface, ipnet, nil
		}
	}
	return nil, nil, errors.New("no valid IPv4 address found on interface")
}

// GetDefaultInterface intenta encontrar la mejor interfaz de red para usar por defecto.
func GetDefaultInterface() (*net.Interface, *net.IPNet, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, fmt.Errorf("could not list network interfaces: %w", err)
	}

	// UDP connect performs a route lookup without sending any packet.
	if conn, err := net.DialUDP("udp4",nil,&net.UDPAddr{IP:net.IPv4(192,0,2,1),Port:9}); err==nil {
		local := conn.LocalAddr().(*net.UDPAddr).IP; conn.Close()
		for _, iface := range ifaces {
			if len(iface.HardwareAddr)!=6 || iface.Flags&net.FlagUp==0 { continue }
			addrs,_ := iface.Addrs()
			for _, a:=range addrs { if ipnet,ok:=a.(*net.IPNet);ok && ipnet.IP.Equal(local) { return &iface,ipnet,nil } }
		}
	}
	for _, iface := range ifaces {
		// Criterios para una buena interfaz por defecto:
		// 1. Está activa (Up).
		// 2. No es una interfaz de loopback.
		// 3. Soporta multicast (un buen indicador de que es una interfaz "real").
		// 4. Tiene al menos una dirección IPv4.
		if len(iface.HardwareAddr) != 6 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue // No podemos obtener direcciones, la saltamos.
		}

		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
				// Encontramos una interfaz adecuada. La devolvemos.
				return &iface, ipnet, nil
			}
		}
	}

	return nil, nil, errors.New("could not find an active valid network interface with an IPv4 address")
}
