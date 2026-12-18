package client

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mdnsMulticastIP   = "224.0.0.251"
	mdnsMulticastPort = 5353
	mdnsServiceType   = "_smb._tcp.local."
	mdnsMetaQuery     = "_services._dns-sd._udp.local."
	mdnsDefaultTTL    = uint32(120)

	dnsTypeA   uint16 = 1
	dnsTypePTR uint16 = 12
	dnsTypeTXT uint16 = 16
	dnsTypeSRV uint16 = 33
	dnsTypeANY uint16 = 255

	dnsClassIN         uint16 = 1
	dnsClassCacheFlush uint16 = 0x8001
)

// smbMDNSAdvertiser publishes an RFC 6762/6763 _smb._tcp.local. service on the LAN
// so mobile & desktop clients (VLC, OPlayer, Finder, iOS Files) can auto-discover Aran SMB.
type smbMDNSAdvertiser struct {
	instanceName string // e.g. "Aran-TX2"
	instanceFQDN string // e.g. "Aran-TX2._smb._tcp.local."
	hostFQDN     string // e.g. "aran-tx2.local."
	port         uint16
	ips          []net.IP

	conns  []*net.UDPConn
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

func (a *smbMDNSAdvertiser) ServiceName() string {
	if a == nil {
		return ""
	}
	return fmt.Sprintf("%s (%s:%d)", a.instanceName, mdnsServiceType, a.port)
}

func startSMBMDNS(listenAddr string) (*smbMDNSAdvertiser, error) {
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid smb port %q", portStr)
	}

	// Never advertise loopback-only SMB servers on the LAN.
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil, nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil, nil
	}

	ips, ifaces := collectLANIPv4s(host)
	if len(ips) == 0 {
		return nil, nil
	}

	rawHost, _ := os.Hostname()
	slug := sanitizeMDNSLabel(rawHost)
	instanceName := "Aran"
	hostLabel := "aran-smb"
	if slug != "" {
		instanceName = "Aran-" + slug
		if len(instanceName) > 48 {
			instanceName = instanceName[:48]
		}
		hostLabel = "aran-" + strings.ToLower(slug)
		if len(hostLabel) > 48 {
			hostLabel = hostLabel[:48]
		}
	}

	mcastAddr := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastIP), Port: mdnsMulticastPort}
	var conns []*net.UDPConn
	for _, ifc := range ifaces {
		c, lerr := net.ListenMulticastUDP("udp4", &ifc, mcastAddr)
		if lerr != nil {
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		c, lerr := net.ListenMulticastUDP("udp4", nil, mcastAddr)
		if lerr != nil {
			return nil, fmt.Errorf("mdns listen %s:%d: %w", mdnsMulticastIP, mdnsMulticastPort, lerr)
		}
		conns = append(conns, c)
	}

	ctx, cancel := context.WithCancel(context.Background())
	adv := &smbMDNSAdvertiser{
		instanceName: instanceName,
		instanceFQDN: instanceName + "." + mdnsServiceType,
		hostFQDN:     hostLabel + ".local.",
		port:         uint16(portNum),
		ips:          ips,
		conns:        conns,
		cancel:       cancel,
	}

	// Start listener goroutines per interface socket.
	for _, c := range conns {
		adv.wg.Add(1)
		go adv.serveSocket(ctx, c, mcastAddr)
	}

	// Unsolicited announcements (RFC 6762 section 8.3: initial burst + periodic refresh).
	adv.wg.Add(1)
	go func() {
		defer adv.wg.Done()
		adv.announce(mcastAddr, mdnsDefaultTTL)
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
			adv.announce(mcastAddr, mdnsDefaultTTL)
		}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				adv.announce(mcastAddr, mdnsDefaultTTL)
			}
		}
	}()

	return adv, nil
}

func (a *smbMDNSAdvertiser) Close() {
	if a == nil {
		return
	}
	a.once.Do(func() {
		mcastAddr := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastIP), Port: mdnsMulticastPort}
		// RFC 6762 goodbye packet with TTL=0
		a.announce(mcastAddr, 0)
		if a.cancel != nil {
			a.cancel()
		}
		for _, c := range a.conns {
			_ = c.Close()
		}
		a.wg.Wait()
	})
}

func (a *smbMDNSAdvertiser) announce(dst *net.UDPAddr, ttl uint32) {
	pkt := a.buildResponsePacket(0, true, true, true, true, ttl)
	for _, c := range a.conns {
		_, _ = c.WriteToUDP(pkt, dst)
	}
}

func (a *smbMDNSAdvertiser) serveSocket(ctx context.Context, c *net.UDPConn, mcastAddr *net.UDPAddr) {
	defer a.wg.Done()
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n < 12 {
			continue
		}
		a.handlePacket(c, mcastAddr, src, buf[:n])
	}
}

func (a *smbMDNSAdvertiser) handlePacket(c *net.UDPConn, mcastAddr, src *net.UDPAddr, pkt []byte) {
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 != 0 {
		// Response packet, ignore.
		return
	}
	const maxMDNSQuestions = 32
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qdCount == 0 || qdCount > maxMDNSQuestions {
		return
	}
	txID := binary.BigEndian.Uint16(pkt[0:2])

	var wantMeta, wantPTR, wantSRVTXT, wantA, wantUnicast bool
	off := 12
	parsedQuestions := 0
	for i := 0; i < qdCount && off < len(pkt); i++ {
		name, nextOff, ok := parseDNSName(pkt, off)
		if !ok || nextOff+4 > len(pkt) {
			break
		}
		qtype := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
		qclassRaw := binary.BigEndian.Uint16(pkt[nextOff+2 : nextOff+4])
		off = nextOff + 4
		parsedQuestions++

		if qclassRaw&0x8000 != 0 {
			wantUnicast = true
		}
		qclass := qclassRaw & 0x7FFF
		if qclass != dnsClassIN && qclass != 255 {
			continue
		}

		lname := strings.ToLower(name)
		switch {
		case lname == mdnsMetaQuery && (qtype == dnsTypePTR || qtype == dnsTypeANY):
			wantMeta = true
			wantPTR = true
			wantSRVTXT = true
			wantA = true
		case lname == mdnsServiceType && (qtype == dnsTypePTR || qtype == dnsTypeANY):
			wantPTR = true
			wantSRVTXT = true
			wantA = true
		case lname == strings.ToLower(a.instanceFQDN) && (qtype == dnsTypeSRV || qtype == dnsTypeTXT || qtype == dnsTypeANY):
			wantSRVTXT = true
			wantA = true
		case lname == strings.ToLower(a.hostFQDN) && (qtype == dnsTypeA || qtype == dnsTypeANY):
			wantA = true
		}
	}

	if !wantMeta && !wantPTR && !wantSRVTXT && !wantA {
		return
	}

	// RFC 6762 section 6.7: legacy unicast queries (src port != 5353) must echo
	// the question section, clear the cache-flush bit, and cap TTL to 10s.
	if src != nil && src.Port != mdnsMulticastPort {
		const maxUnicastPayload = 1472
		if off-12 > 512 {
			return
		}
		resp := a.buildLegacyUnicastResponse(txID, uint16(parsedQuestions), pkt[12:off], wantMeta, wantPTR, wantSRVTXT, wantA)
		if len(resp) <= maxUnicastPayload {
			_, _ = c.WriteToUDP(resp, src)
		}
		return
	}

	resp := a.buildResponsePacket(0, wantMeta, wantPTR, wantSRVTXT, wantA, mdnsDefaultTTL)
	if wantUnicast && src != nil {
		_, _ = c.WriteToUDP(resp, src)
	}
	_, _ = c.WriteToUDP(resp, mcastAddr)
}

func (a *smbMDNSAdvertiser) buildLegacyUnicastResponse(txID, qdCount uint16, questionSection []byte, includeMeta, includePTR, includeSRVTXT, includeA bool) []byte {
	return a.buildPacket(txID, qdCount, questionSection, includeMeta, includePTR, includeSRVTXT, includeA, 10, false)
}

func (a *smbMDNSAdvertiser) buildResponsePacket(txID uint16, includeMeta, includePTR, includeSRVTXT, includeA bool, ttl uint32) []byte {
	return a.buildPacket(txID, 0, nil, includeMeta, includePTR, includeSRVTXT, includeA, ttl, true)
}

func (a *smbMDNSAdvertiser) buildPacket(txID, qdCount uint16, questionSection []byte, includeMeta, includePTR, includeSRVTXT, includeA bool, ttl uint32, cacheFlush bool) []byte {
	uniqueClass := dnsClassIN
	if cacheFlush {
		uniqueClass = dnsClassCacheFlush
	}
	var answers [][]byte
	if includeMeta {
		answers = append(answers, buildDNSRR(mdnsMetaQuery, dnsTypePTR, dnsClassIN, ttl, encodeDNSName(mdnsServiceType)))
	}
	if includePTR {
		answers = append(answers, buildDNSRR(mdnsServiceType, dnsTypePTR, dnsClassIN, ttl, encodeDNSName(a.instanceFQDN)))
	}
	if includeSRVTXT {
		var srvRData []byte
		var hdr [6]byte
		// Priority=0, Weight=0, Port=a.port
		binary.BigEndian.PutUint16(hdr[4:6], a.port)
		srvRData = append(srvRData, hdr[:]...)
		srvRData = append(srvRData, encodeDNSName(a.hostFQDN)...)
		answers = append(answers, buildDNSRR(a.instanceFQDN, dnsTypeSRV, uniqueClass, ttl, srvRData))
		// Minimal empty TXT record (RFC 6763 section 6.1: single zero length byte)
		answers = append(answers, buildDNSRR(a.instanceFQDN, dnsTypeTXT, uniqueClass, ttl, []byte{0}))
	}
	if includeA {
		for _, ip := range a.ips {
			if ip4 := ip.To4(); ip4 != nil {
				answers = append(answers, buildDNSRR(a.hostFQDN, dnsTypeA, uniqueClass, ttl, ip4))
			}
		}
	}

	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], txID)
	binary.BigEndian.PutUint16(out[2:4], 0x8400) // QR=1, AA=1
	binary.BigEndian.PutUint16(out[4:6], qdCount)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(answers)))
	if len(questionSection) > 0 {
		out = append(out, questionSection...)
	}
	for _, rr := range answers {
		out = append(out, rr...)
	}
	return out
}

func buildDNSRR(name string, rtype, rclass uint16, ttl uint32, rdata []byte) []byte {
	out := encodeDNSName(name)
	var meta [10]byte
	binary.BigEndian.PutUint16(meta[0:2], rtype)
	binary.BigEndian.PutUint16(meta[2:4], rclass)
	binary.BigEndian.PutUint32(meta[4:8], ttl)
	binary.BigEndian.PutUint16(meta[8:10], uint16(len(rdata)))
	out = append(out, meta[:]...)
	out = append(out, rdata...)
	return out
}

func encodeDNSName(fqdn string) []byte {
	s := strings.TrimSuffix(fqdn, ".")
	if s == "" {
		return []byte{0}
	}
	parts := strings.Split(s, ".")
	var out []byte
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 {
			continue
		}
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	out = append(out, 0)
	return out
}

func parseDNSName(pkt []byte, offset int) (string, int, bool) {
	const maxDNSNameLen = 255
	var labels []string
	cur := offset
	nextOff := -1
	jumps := 0
	totalLen := 0
	for {
		if cur >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[cur])
		if l == 0 {
			if nextOff < 0 {
				nextOff = cur + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if nextOff < 0 {
				nextOff = cur + 2
			}
			jumps++
			// RFC 1035 compression pointers must strictly point backwards to prior occurrences.
			if jumps > 16 || ptr >= cur || ptr >= len(pkt) {
				return "", 0, false
			}
			cur = ptr
			continue
		}
		if l > 63 || cur+1+l > len(pkt) {
			return "", 0, false
		}
		totalLen += l + 1
		if totalLen > maxDNSNameLen {
			return "", 0, false
		}
		labels = append(labels, string(pkt[cur+1:cur+1+l]))
		cur += 1 + l
	}
	return strings.Join(labels, ".") + ".", nextOff, true
}

func sanitizeMDNSLabel(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func firstLANIPv4() string {
	ips, _ := collectLANIPv4s("")
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func collectLANIPv4s(bindHost string) ([]net.IP, []net.Interface) {
	if ip := net.ParseIP(bindHost); ip != nil && !ip.IsUnspecified() {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() {
			// Explicit non-IPv4 (e.g. IPv6) or loopback listener: never advertise unrelated IPv4 addresses.
			return nil, nil
		}
		ifcs, _ := net.Interfaces()
		var matched []net.Interface
		for _, ifc := range ifcs {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagMulticast == 0 {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.Equal(ip4) {
					matched = append(matched, ifc)
					break
				}
			}
		}
		return []net.IP{ip4}, matched
	}

	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var preferredIPs, fallbackIPs []net.IP
	var matchedIfcs []net.Interface
	for _, ifc := range ifcs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		lowerName := strings.ToLower(ifc.Name)
		isVirtual := strings.Contains(lowerName, "vethernet") ||
			strings.Contains(lowerName, "wsl") ||
			strings.Contains(lowerName, "hyper-v") ||
			strings.Contains(lowerName, "docker") ||
			strings.Contains(lowerName, "vbox") ||
			strings.Contains(lowerName, "vmware") ||
			strings.Contains(lowerName, "tailscale") ||
			strings.Contains(lowerName, "zerotier") ||
			strings.Contains(lowerName, "loopback")

		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		addedIfc := false
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
				continue
			}
			if !isVirtual && isPrivateIPv4(ip4) {
				preferredIPs = append(preferredIPs, ip4)
				if !addedIfc && ifc.Flags&net.FlagMulticast != 0 {
					matchedIfcs = append(matchedIfcs, ifc)
					addedIfc = true
				}
			} else {
				fallbackIPs = append(fallbackIPs, ip4)
			}
		}
	}
	if len(preferredIPs) > 0 {
		return preferredIPs, matchedIfcs
	}
	return fallbackIPs, matchedIfcs
}

func isPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		(ip4[0] == 192 && ip4[1] == 168)
}
