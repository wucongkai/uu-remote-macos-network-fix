package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSplitDelay is the pause between the first 1-byte TLS handshake record
	// and the remaining ClientHello record bytes.
	DefaultSplitDelay = 20 * time.Millisecond

	// DefaultProbeHost is the NetEase UU endpoint used for connectivity verification.
	DefaultProbeHost = "api.nrd.nie.163.com"

	// DefaultIdleTimeout is the bidirectional relay inactivity timeout.
	DefaultIdleTimeout = 300 * time.Second
)

var (
	// AllowedSuffixes matches the domain allowlist shared across desktop, Android, and Python.
	AllowedSuffixes = []string{
		"163.com",
		"netease.com",
		"gameviewer.com",
		"126.net",
		"127.net",
	}

	// DefaultDNSServers are queried over TCP port 53 to bypass broken UDP DNS paths.
	// Includes public resolvers and HDU campus DNS servers so failover can discover
	// reachable regional nodes when a single resolver returns an unreachable IP.
	DefaultDNSServers = []string{
		"223.5.5.5:53",
		"210.32.32.1:53",
		"210.32.32.10:53",
		"119.29.29.29:53",
	}

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	nonGlobalPrefixes = mustParsePrefixes(
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"255.255.255.255/32",
		"2001:db8::/32",
	)
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsGlobalIP reports whether addr is a publicly routable IP address.
func IsGlobalIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range nonGlobalPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// IsP2PAllowedIP reports whether addr is an IPv4 address permitted in P2P mode:
// publicly routable IPv4, RFC 1918 private LAN/campus IPv4, or RFC 6598 CGNAT IPv4.
// Loopback, link-local, multicast, broadcast, reserved, and IPv6 addresses are always rejected.
func IsP2PAllowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	if IsGlobalIP(addr) {
		return true
	}
	return addr.IsPrivate() || cgnatPrefix.Contains(addr)
}

// AllowedHost reports whether host matches one of the allowed UU / NetEase domain suffixes.
func AllowedHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, suffix := range AllowedSuffixes {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

// FilterGlobalIPv4 returns deduplicated publicly routable IPv4 address strings in input order.
func FilterGlobalIPv4(ips []string) []string {
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is4() || !IsGlobalIP(addr) {
			continue
		}
		ip := addr.String()
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// ForwardInitial reads the first TLS handshake record (0x16) and splits its
// plaintext record framing into 1 byte + (N-1) bytes with a short delay.
// The TLS handshake transcript, SNI, certificates, and encrypted traffic are untouched.
func ForwardInitial(clientReader io.Reader, clientConn net.Conn, upstream io.Writer, delay time.Duration) error {
	if clientConn != nil {
		_ = clientConn.SetReadDeadline(time.Now().Add(8 * time.Second))
	}
	var first [1]byte
	if _, err := io.ReadFull(clientReader, first[:]); err != nil {
		return err
	}
	if first[0] != 0x16 {
		_, err := upstream.Write(first[:])
		return err
	}

	var rest [4]byte
	if _, err := io.ReadFull(clientReader, rest[:]); err != nil {
		return err
	}
	var header [5]byte
	header[0] = first[0]
	copy(header[1:], rest[:])

	size := int(binary.BigEndian.Uint16(header[3:5]))
	if size > 18432 {
		return errors.New("oversized TLS record")
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(clientReader, payload); err != nil {
		return err
	}

	const cut = 1
	if !(0 < cut && cut < size) {
		full := make([]byte, 5+size)
		copy(full[:5], header[:])
		copy(full[5:], payload)
		_, err := upstream.Write(full)
		return err
	}

	part1 := make([]byte, 5+cut)
	copy(part1[:3], header[:3])
	binary.BigEndian.PutUint16(part1[3:5], uint16(cut))
	copy(part1[5:], payload[:cut])

	part2 := make([]byte, 5+(size-cut))
	copy(part2[:3], header[:3])
	binary.BigEndian.PutUint16(part2[3:5], uint16(size-cut))
	copy(part2[5:], payload[cut:])

	if _, err := upstream.Write(part1); err != nil {
		return err
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	_, err := upstream.Write(part2)
	return err
}

// Relay copies data bidirectionally between client and upstream until both sides close or idle out.
func Relay(clientReader io.Reader, client, upstream net.Conn) {
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		CopyWithIdleTimeout(upstream, clientReader, client, DefaultIdleTimeout)
		CloseWrite(upstream)
	}()

	go func() {
		defer wg.Done()
		CopyWithIdleTimeout(client, upstream, upstream, DefaultIdleTimeout)
		CloseWrite(client)
	}()

	wg.Wait()
}

// CopyWithIdleTimeout streams bytes from src to dst, refreshing srcConn's read deadline on every chunk.
func CopyWithIdleTimeout(dst io.Writer, src io.Reader, srcConn net.Conn, timeout time.Duration) {
	buf := make([]byte, 32*1024)
	for {
		if srcConn != nil {
			_ = srcConn.SetReadDeadline(time.Now().Add(timeout))
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// CloseWrite half-closes a connection if supported, otherwise closes it completely.
func CloseWrite(conn net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	} else {
		_ = conn.Close()
	}
}

// DialFunc dials a network address with context.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// QueryTCPDNS sends a single DNS query packet over TCP (RFC 1035 framing) and returns
// deduplicated public IPv4 answers and their minimum TTL.
func QueryTCPDNS(ctx context.Context, dial DialFunc, serverAddr string, qid uint16, packet []byte) ([]string, uint32, error) {
	reply, err := ExchangeRawTCPDNS(ctx, dial, serverAddr, packet)
	if err != nil {
		return nil, 0, err
	}
	return ParseDNSResponse(reply, qid)
}

// ExchangeRawTCPDNS sends a raw DNS query packet over TCP and returns the raw DNS response payload.
func ExchangeRawTCPDNS(ctx context.Context, dial DialFunc, serverAddr string, query []byte) ([]byte, error) {
	dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	conn, err := dial(dCtx, "tcp", serverAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, errors.New("invalid DNS response length")
	}
	reply := make([]byte, respLen)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// BuildDNSQuery builds an RFC 1035 A/IN DNS query packet for host.
func BuildDNSQuery(qid uint16, host string) ([]byte, error) {
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	var question []byte
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid domain label: %q", label)
		}
		question = append(question, byte(len(label)))
		question = append(question, []byte(label)...)
	}
	question = append(question, 0x00, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN

	packet := make([]byte, 12+len(question))
	binary.BigEndian.PutUint16(packet[0:2], qid)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(packet[4:6], 1)      // QDCOUNT=1
	copy(packet[12:], question)
	return packet, nil
}

// SkipDNSName advances pos past a DNS name (handling compression pointers).
func SkipDNSName(data []byte, pos int) (int, error) {
	for {
		if pos >= len(data) {
			return 0, errors.New("truncated DNS name")
		}
		size := int(data[pos])
		if size&0xc0 == 0xc0 {
			if pos+2 > len(data) {
				return 0, errors.New("truncated DNS compression pointer")
			}
			return pos + 2, nil
		}
		pos++
		if size == 0 {
			return pos, nil
		}
		pos += size
		if pos > len(data) {
			return 0, errors.New("truncated DNS label")
		}
	}
}

// DNSQuestion holds the parsed first question from a DNS query packet.
type DNSQuestion struct {
	QID         uint16
	Name        string
	QType       uint16
	QClass      uint16
	QuestionEnd int
}

// ParseDNSQuestion parses the first question section of a DNS query packet.
func ParseDNSQuestion(packet []byte) (DNSQuestion, error) {
	if len(packet) < 12 {
		return DNSQuestion{}, errors.New("short DNS packet")
	}
	qid := binary.BigEndian.Uint16(packet[0:2])
	qd := binary.BigEndian.Uint16(packet[4:6])
	if qd < 1 {
		return DNSQuestion{}, errors.New("DNS packet has no question")
	}

	var labels []string
	pos := 12
	for {
		if pos >= len(packet) {
			return DNSQuestion{}, errors.New("truncated DNS question name")
		}
		size := int(packet[pos])
		if size&0xc0 != 0 {
			return DNSQuestion{}, errors.New("unexpected compression pointer in DNS question")
		}
		pos++
		if size == 0 {
			break
		}
		if pos+size > len(packet) {
			return DNSQuestion{}, errors.New("truncated DNS label")
		}
		labels = append(labels, strings.ToLower(string(packet[pos:pos+size])))
		pos += size
	}
	if pos+4 > len(packet) {
		return DNSQuestion{}, errors.New("truncated DNS question trailer")
	}
	qtype := binary.BigEndian.Uint16(packet[pos : pos+2])
	qclass := binary.BigEndian.Uint16(packet[pos+2 : pos+4])
	return DNSQuestion{
		QID:         qid,
		Name:        strings.Join(labels, "."),
		QType:       qtype,
		QClass:      qclass,
		QuestionEnd: pos + 4,
	}, nil
}

// BuildDNSAResponse constructs a standard NOERROR DNS reply containing the given IPv4 A records.
func BuildDNSAResponse(query []byte, questionEnd int, ips []netip.Addr, ttl uint32) []byte {
	var valid [][4]byte
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() && ip.Is4() {
			valid = append(valid, ip.As4())
		}
	}
	resp := make([]byte, questionEnd, questionEnd+len(valid)*16)
	copy(resp, query[:questionEnd])
	// Preserve RD (0x0100), set QR=1 (0x8000), RA=1 (0x0080), RCODE=0.
	rd := binary.BigEndian.Uint16(query[2:4]) & 0x0100
	binary.BigEndian.PutUint16(resp[2:4], 0x8080|rd)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(valid)))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	for _, ip4 := range valid {
		var rr [16]byte
		rr[0] = 0xc0 // compression pointer to offset 12 (the question name)
		rr[1] = 0x0c
		binary.BigEndian.PutUint16(rr[2:4], 1) // TYPE=A
		binary.BigEndian.PutUint16(rr[4:6], 1) // CLASS=IN
		binary.BigEndian.PutUint32(rr[6:10], ttl)
		binary.BigEndian.PutUint16(rr[10:12], 4) // RDLENGTH=4
		copy(rr[12:16], ip4[:])
		resp = append(resp, rr[:]...)
	}
	return resp
}

// BuildDNSEmptyResponse constructs a NOERROR DNS reply with 0 answers (e.g. for suppressed AAAA queries).
func BuildDNSEmptyResponse(query []byte, questionEnd int) []byte {
	return BuildDNSAResponse(query, questionEnd, nil, 0)
}

// ParseDNSResponse parses a DNS response and extracts deduplicated publicly routable IPv4 A records.
func ParseDNSResponse(reply []byte, expectedQID uint16) ([]string, uint32, error) {
	if len(reply) < 12 {
		return nil, 0, errors.New("short DNS reply")
	}
	ident := binary.BigEndian.Uint16(reply[0:2])
	flags := binary.BigEndian.Uint16(reply[2:4])
	qd := int(binary.BigEndian.Uint16(reply[4:6]))
	an := int(binary.BigEndian.Uint16(reply[6:8]))
	if ident != expectedQID || (flags&0x000f) != 0 {
		return nil, 0, errors.New("DNS response error")
	}

	pos := 12
	var err error
	for i := 0; i < qd; i++ {
		pos, err = SkipDNSName(reply, pos)
		if err != nil {
			return nil, 0, err
		}
		pos += 4
		if pos > len(reply) {
			return nil, 0, errors.New("truncated DNS question")
		}
	}

	var ips []string
	seen := make(map[string]struct{})
	var minTTL uint32 = 300
	for i := 0; i < an; i++ {
		pos, err = SkipDNSName(reply, pos)
		if err != nil {
			return nil, 0, err
		}
		if pos+10 > len(reply) {
			return nil, 0, errors.New("truncated DNS answer header")
		}
		rtype := binary.BigEndian.Uint16(reply[pos : pos+2])
		rclass := binary.BigEndian.Uint16(reply[pos+2 : pos+4])
		rttl := binary.BigEndian.Uint32(reply[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(reply[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(reply) {
			return nil, 0, errors.New("truncated DNS rdata")
		}
		rdata := reply[pos : pos+rdlen]
		pos += rdlen
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			addr := netip.AddrFrom4([4]byte{rdata[0], rdata[1], rdata[2], rdata[3]})
			if IsGlobalIP(addr) {
				ip := addr.String()
				if _, ok := seen[ip]; !ok {
					seen[ip] = struct{}{}
					ips = append(ips, ip)
				}
				if rttl < minTTL {
					minTTL = rttl
				}
			}
		}
	}
	if len(ips) == 0 {
		return nil, 0, errors.New("DNS no public IPv4 address")
	}
	return ips, minTTL, nil
}

// TLSVersionName converts a crypto/tls version constant to a human-readable string.
func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}

// ProbeResult summarizes an end-to-end HTTPS connectivity probe using TCP DNS and TLS ClientHello splitting.
type ProbeResult struct {
	OK          bool   `json:"ok"`
	StatusCode  int    `json:"statusCode"`
	TLSVersion  string `json:"tlsVersion"`
	TLSVerified bool   `json:"tlsVerified"`
	LatencyMs   int64  `json:"latencyMs"`
	Target      string `json:"target"`
	ResolvedIP  string `json:"resolvedIP,omitempty"`
	Message     string `json:"message"`
}

// ProbeHTTPS verifies TCP DNS resolution, TLS ClientHello 1+(N-1) splitting, and real TLS certificate verification.
func ProbeHTTPS(ctx context.Context, dial DialFunc, dnsServers []string, targetHost string, splitDelay time.Duration, userAgent string) ProbeResult {
	if targetHost == "" {
		targetHost = DefaultProbeHost
	}
	if len(dnsServers) == 0 {
		dnsServers = DefaultDNSServers
	}
	if userAgent == "" {
		userAgent = "UU-HDU-Probe/1.0"
	}
	res := ProbeResult{Target: "https://" + targetHost + "/"}
	start := time.Now()

	var qidBuf [2]byte
	if _, err := rand.Read(qidBuf[:]); err != nil {
		res.Message = fmt.Sprintf("生成 DNS 查询失败: %v", err)
		return res
	}
	qid := binary.BigEndian.Uint16(qidBuf[:])
	pkt, err := BuildDNSQuery(qid, targetHost)
	if err != nil {
		res.Message = fmt.Sprintf("构造 DNS 查询失败: %v", err)
		return res
	}

	var upstream net.Conn
	var chosenIP string
	var lastErr error
	tried := make(map[string]struct{})
	for _, srv := range dnsServers {
		if ctx.Err() != nil {
			break
		}
		ips, _, qerr := QueryTCPDNS(ctx, dial, srv, qid, pkt)
		if qerr != nil {
			if lastErr == nil {
				lastErr = fmt.Errorf("TCP DNS 解析失败: %w", qerr)
			}
			continue
		}
		for _, ip := range FilterGlobalIPv4(ips) {
			if _, seen := tried[ip]; seen {
				continue
			}
			tried[ip] = struct{}{}
			dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			conn, derr := dial(dCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(443)))
			cancel()
			if derr == nil {
				upstream = conn
				chosenIP = ip
				break
			}
			lastErr = fmt.Errorf("上游 TCP 连接失败: %w", derr)
		}
		if upstream != nil {
			break
		}
	}
	if upstream == nil {
		if lastErr != nil {
			res.Message = lastErr.Error()
		} else {
			res.Message = "TCP DNS 未返回可达的公网 IPv4 地址"
		}
		return res
	}
	defer upstream.Close()
	res.ResolvedIP = chosenIP

	// Pipe tls.Client through ForwardInitial so the probe exercises the exact 1+(N-1) ClientHello split.
	clientSide, adapterSide := net.Pipe()
	defer clientSide.Close()
	defer adapterSide.Close()

	go func() {
		defer adapterSide.Close()
		defer upstream.Close()
		reader := bufio.NewReader(adapterSide)
		if err := ForwardInitial(reader, adapterSide, upstream, splitDelay); err != nil {
			return
		}
		Relay(reader, adapterSide, upstream)
	}()

	_ = clientSide.SetDeadline(time.Now().Add(12 * time.Second))
	tlsConn := tls.Client(clientSide, &tls.Config{
		ServerName: targetHost,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.Message = fmt.Sprintf("TLS 握手或证书验证失败: %v", err)
		return res
	}
	state := tlsConn.ConnectionState()
	res.TLSVerified = true
	res.TLSVersion = TLSVersionName(state.Version)

	httpReq := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n", targetHost, userAgent)
	if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
		res.Message = fmt.Sprintf("发送 HTTPS 请求失败: %v", err)
		return res
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodHead})
	if err != nil {
		res.Message = fmt.Sprintf("读取 HTTPS 响应失败: %v", err)
		return res
	}
	_ = resp.Body.Close()

	res.OK = true
	res.StatusCode = resp.StatusCode
	res.LatencyMs = time.Since(start).Milliseconds()
	res.Message = fmt.Sprintf("连接正常（HTTP %d，%s 证书校验通过，节点 %s，耗时 %d ms）", res.StatusCode, res.TLSVersion, chosenIP, res.LatencyMs)
	return res
}
