package proxy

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
	"sync/atomic"
	"time"
)

// Logger is the minimal logging interface used by the proxy server.
type Logger interface {
	Info(format string, args ...any)
	Warn(format string, args ...any)
	Error(format string, args ...any)
}

type noopLogger struct{}

func (noopLogger) Info(string, ...any)  {}
func (noopLogger) Warn(string, ...any)  {}
func (noopLogger) Error(string, ...any) {}

var (
	// AllowedSuffixes matches the domain allowlist from uu_connection_proxy.py.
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

type dnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

var (
	errDNSFailed   = errors.New("DNS resolution failed")
	errNoUntriedIP = errors.New("no untried upstream IP")
)

// Server is a loopback-only SOCKS5 & HTTP CONNECT proxy that uses TCP DNS and
// splits the initial TLS ClientHello record into 1 + (N-1) bytes.
type Server struct {
	log               Logger
	dnsServers        []string
	splitDelay        time.Duration
	attemptTimeout    time.Duration
	badIPTTL          time.Duration
	dialFunc          func(ctx context.Context, network, addr string) (net.Conn, error)
	resolveFn         func(ctx context.Context, host string) ([]string, error)
	fallbackResolveFn func(ctx context.Context, host string) ([]string, error)

	mu       sync.Mutex
	listener net.Listener
	running  bool
	port     int
	wg       sync.WaitGroup

	dnsMu    sync.Mutex
	dnsCache map[string]dnsCacheEntry
	badIPs   map[string]time.Time

	activeConns atomic.Int64
	totalConns  atomic.Int64
	onStats     func()
}

// Stats contains live runtime metrics of the proxy server.
type Stats struct {
	Running     bool  `json:"running"`
	Port        int   `json:"port"`
	ActiveConns int64 `json:"activeConns"`
	TotalConns  int64 `json:"totalConns"`
}

// NewServer creates a new proxy Server instance.
func NewServer(log Logger) *Server {
	if log == nil {
		log = noopLogger{}
	}
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	s := &Server{
		log:            log,
		dnsServers:     append([]string(nil), DefaultDNSServers...),
		splitDelay:     20 * time.Millisecond,
		attemptTimeout: 3 * time.Second,
		badIPTTL:       5 * time.Minute,
		dialFunc:       dialer.DialContext,
		dnsCache:       make(map[string]dnsCacheEntry),
		badIPs:         make(map[string]time.Time),
	}
	s.resolveFn = s.resolveTCPDNS
	s.fallbackResolveFn = s.resolveSystemDNS
	return s
}

// SetStatsHook sets an optional callback triggered when connection counts change.
func (s *Server) SetStatsHook(fn func()) {
	s.mu.Lock()
	s.onStats = fn
	s.mu.Unlock()
}

func (s *Server) notifyStats() {
	s.mu.Lock()
	fn := s.onStats
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// Start begins listening on 127.0.0.1:port. Passing port=0 picks an ephemeral port.
func (s *Server) Start(port int) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("无法监听 %s: %w", addr, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	s.listener = ln
	s.running = true
	s.port = actualPort
	s.wg.Add(1)
	s.mu.Unlock()

	s.log.Info("UU 代理核心已启动，监听 127.0.0.1:%d", actualPort)
	s.notifyStats()

	go s.acceptLoop(ln)
	return nil
}

// Stop closes the listener and stops accepting new connections.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	ln := s.listener
	s.listener = nil
	s.running = false
	s.mu.Unlock()

	err := ln.Close()
	s.wg.Wait()
	s.log.Info("UU 代理核心已停止")
	s.notifyStats()
	return err
}

// Stats returns a snapshot of current server state.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	running := s.running
	port := s.port
	s.mu.Unlock()
	return Stats{
		Running:     running,
		Port:        port,
		ActiveConns: s.activeConns.Load(),
		TotalConns:  s.totalConns.Load(),
	}
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
				return
			}
			s.log.Warn("accept error: %v", err)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(client net.Conn) {
	defer client.Close()
	s.activeConns.Add(1)
	s.totalConns.Add(1)
	s.notifyStats()
	defer func() {
		s.activeConns.Add(-1)
		s.notifyStats()
	}()

	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReader(client)
	peeked, err := reader.Peek(1)
	if err != nil {
		return
	}
	if peeked[0] == 0x05 {
		s.handleSOCKS5(client, reader)
		return
	}
	s.handleHTTPConnect(client, reader)
}

func (s *Server) handleHTTPConnect(client net.Conn, reader *bufio.Reader) {
	line, err := readLineLimited(reader, 8192)
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 3 {
		return
	}
	method, target := parts[0], parts[1]
	if method != http.MethodConnect {
		_, _ = client.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}

	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		idx := strings.LastIndex(target, ":")
		if idx <= 0 || idx == len(target)-1 {
			_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
		host, portText = target[:idx], target[idx+1:]
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	port, err := strconv.Atoi(portText)
	if err != nil || !AllowedHost(host) || port != 443 {
		s.log.Warn("拒绝 HTTP CONNECT host=%s port=%d", host, port)
		_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}

	totalHeaderBytes := 0
	for {
		hdr, err := readLineLimited(reader, 8192)
		if err != nil {
			return
		}
		totalHeaderBytes += len(hdr) + 2
		if totalHeaderBytes > 32768 {
			return
		}
		if hdr == "" {
			break
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	upstream, ip, err := s.dialUpstream(ctx, host, port)
	cancel()
	if err != nil {
		if errors.Is(err, errDNSFailed) {
			s.log.Warn("HTTP DNS 解析失败 host=%s err=%v", host, err)
		} else {
			s.log.Warn("HTTP 上游连接失败 host=%s err=%v", host, err)
		}
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	defer upstream.Close()

	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	if err := ForwardInitial(reader, client, upstream, s.splitDelay); err != nil {
		s.log.Warn("HTTP 初始握手转发失败 host=%s err=%v", host, err)
		return
	}
	s.log.Info("HTTP 已建立隧道 host=%s ip=%s", host, ip)
	relay(reader, client, upstream)
}

func (s *Server) handleSOCKS5(client net.Conn, reader *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(reader, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = client.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(reader, req[:]); err != nil {
		return
	}
	version, command, kind := req[0], req[1], req[3]

	var host string
	switch kind {
	case 0x03: // Domain
		sizeByte, err := reader.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, int(sizeByte))
		if _, err := io.ReadFull(reader, buf); err != nil {
			return
		}
		host = strings.TrimSuffix(strings.ToLower(string(buf)), ".")
	case 0x01: // IPv4
		var ip4 [4]byte
		if _, err := io.ReadFull(reader, ip4[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(ip4).String()
	case 0x04: // IPv6
		var ip6 [16]byte
		if _, err := io.ReadFull(reader, ip6[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(ip6).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(reader, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))

	var permitted bool
	if addr, err := netip.ParseAddr(host); err == nil {
		permitted = IsGlobalIP(addr)
	} else {
		permitted = AllowedHost(host)
	}

	if version != 0x05 || command != 0x01 || !permitted || port != 443 {
		s.log.Warn("拒绝 SOCKS5 host=%s port=%d", host, port)
		_, _ = client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	upstream, ip, err := s.dialUpstream(ctx, host, port)
	cancel()
	if err != nil {
		if errors.Is(err, errDNSFailed) {
			s.log.Warn("SOCKS5 DNS 解析失败 host=%s err=%v", host, err)
			_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		} else {
			s.log.Warn("SOCKS5 上游连接失败 host=%s err=%v", host, err)
			_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}
		return
	}
	defer upstream.Close()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	if err := ForwardInitial(reader, client, upstream, s.splitDelay); err != nil {
		s.log.Warn("SOCKS5 初始握手转发失败 host=%s err=%v", host, err)
		return
	}
	s.log.Info("SOCKS5 已建立隧道 host=%s ip=%s", host, ip)
	relay(reader, client, upstream)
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

func relay(clientReader io.Reader, client, upstream net.Conn) {
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	const idleTimeout = 300 * time.Second
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		copyWithIdleTimeout(upstream, clientReader, client, idleTimeout)
		closeWrite(upstream)
	}()

	go func() {
		defer wg.Done()
		copyWithIdleTimeout(client, upstream, upstream, idleTimeout)
		closeWrite(client)
	}()

	wg.Wait()
}

func copyWithIdleTimeout(dst io.Writer, src io.Reader, srcConn net.Conn, timeout time.Duration) {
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

func closeWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	} else {
		_ = conn.Close()
	}
}

func readLineLimited(r *bufio.Reader, maxLen int) (string, error) {
	var out []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			if len(out) > 0 && out[len(out)-1] == '\r' {
				out = out[:len(out)-1]
			}
			return string(out), nil
		}
		out = append(out, b)
		if len(out) > maxLen {
			return "", errors.New("line too long")
		}
	}
}

func (s *Server) dialUpstream(ctx context.Context, host string, port int) (net.Conn, string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !addr.Is4() || !IsGlobalIP(addr) {
			return nil, "", fmt.Errorf("%w: non-global or IPv6 upstream is not supported", errDNSFailed)
		}
		ip := addr.String()
		conn, derr := s.dialAttempt(ctx, ip, port)
		if derr != nil {
			return nil, "", derr
		}
		return conn, ip, nil
	}

	ips, dnsErr := s.resolveFn(ctx, host)
	tried := make(map[string]struct{}, len(ips))
	var deferredBad []string
	var lastDialErr error

	if dnsErr == nil {
		ips = filterGlobalIPv4(ips)
		if len(ips) == 0 {
			dnsErr = errors.New("DNS no public IPv4 address")
		} else {
			good, bad := s.partitionGoodBad(ips)
			deferredBad = append(deferredBad, bad...)
			if len(good) > 0 {
				// Reserve time for fallback resolution & dialing when multiple primary IPs fail.
				primaryCtx := ctx
				var primaryCancel context.CancelFunc
				if s.fallbackResolveFn != nil && s.attemptTimeout > 0 {
					primaryCtx, primaryCancel = context.WithTimeout(ctx, s.attemptTimeout*2)
				}
				conn, ip, derr := s.tryDialIPs(primaryCtx, good, port, tried)
				if primaryCancel != nil {
					primaryCancel()
				}
				if derr == nil {
					s.promoteCachedIP(host, ip)
					return conn, ip, nil
				}
				if !errors.Is(derr, errNoUntriedIP) {
					lastDialErr = derr
				}
			}
		}
	}

	// Primary candidates failed, are cooling down, or primary DNS failed: evict stale cache
	// and fall back to remaining resolvers / system DNS to discover reachable public IPv4s.
	s.evictCachedHost(host)
	if s.fallbackResolveFn != nil {
		if ctx.Err() == nil {
			s.log.Info("主解析节点不可达或解析失败，尝试备用 DNS 回退 host=%s", host)
		}
		fbIPs, fbErr := s.fallbackResolveFn(ctx, host)
		if fbErr == nil {
			fbIPs = filterGlobalIPv4(fbIPs)
			if len(fbIPs) > 0 {
				fbGood, fbBad := s.partitionGoodBad(fbIPs)
				deferredBad = append(deferredBad, fbBad...)
				if len(fbGood) > 0 {
					conn, ip, derr := s.tryDialIPs(ctx, fbGood, port, tried)
					if derr == nil {
						s.cacheHostIPs(host, reorderFirst(fbGood, ip), 300)
						return conn, ip, nil
					}
					if !errors.Is(derr, errNoUntriedIP) {
						lastDialErr = derr
					}
				}
			} else if dnsErr != nil {
				dnsErr = fmt.Errorf("%v; fallback DNS no public IPv4 address", dnsErr)
			}
		} else {
			s.log.Warn("备用 DNS 回退失败 host=%s err=%v", host, fbErr)
			if dnsErr != nil {
				dnsErr = fmt.Errorf("%v; fallback DNS: %v", dnsErr, fbErr)
			}
		}
	}

	// Last resort: if all non-cooling-down candidates failed or were empty, still retry
	// cooling-down IPs so a recovered endpoint is never permanently locked out.
	if len(deferredBad) > 0 {
		conn, ip, derr := s.tryDialIPs(ctx, deferredBad, port, tried)
		if derr == nil {
			s.cacheHostIPs(host, []string{ip}, 300)
			return conn, ip, nil
		}
		if !errors.Is(derr, errNoUntriedIP) {
			lastDialErr = derr
		}
	}

	if lastDialErr != nil {
		return nil, "", lastDialErr
	}
	return nil, "", fmt.Errorf("%w: %v", errDNSFailed, dnsErr)
}

func (s *Server) tryDialIPs(ctx context.Context, ips []string, port int, tried map[string]struct{}) (net.Conn, string, error) {
	var lastErr error
	attempted := false
	for _, ip := range ips {
		if _, seen := tried[ip]; seen {
			continue
		}
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", err
		}
		tried[ip] = struct{}{}
		attempted = true
		conn, err := s.dialAttempt(ctx, ip, port)
		if err == nil {
			s.clearBadIP(ip)
			return conn, ip, nil
		}
		if ctx.Err() == nil {
			s.markBadIP(ip)
		}
		lastErr = err
	}
	if !attempted {
		return nil, "", errNoUntriedIP
	}
	return nil, "", lastErr
}

func (s *Server) dialAttempt(ctx context.Context, ip string, port int) (net.Conn, error) {
	dCtx := ctx
	var cancel context.CancelFunc
	if s.attemptTimeout > 0 {
		dCtx, cancel = context.WithTimeout(ctx, s.attemptTimeout)
		defer cancel()
	}
	return s.dialFunc(dCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}

func filterGlobalIPv4(ips []string) []string {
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

func reorderFirst(ips []string, first string) []string {
	out := make([]string, 0, len(ips))
	out = append(out, first)
	for _, ip := range ips {
		if ip != first {
			out = append(out, ip)
		}
	}
	return out
}

func (s *Server) cacheHostIPs(host string, ips []string, ttl uint32) {
	if ttl < 10 {
		ttl = 10
	}
	if ttl > 300 {
		ttl = 300
	}
	copied := append([]string(nil), ips...)
	s.dnsMu.Lock()
	s.dnsCache[host] = dnsCacheEntry{
		ips:       copied,
		expiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
	}
	s.dnsMu.Unlock()
}

func (s *Server) promoteCachedIP(host, ip string) {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	cached, ok := s.dnsCache[host]
	if !ok || len(cached.ips) <= 1 || cached.ips[0] == ip {
		return
	}
	found := false
	for _, existing := range cached.ips {
		if existing == ip {
			found = true
			break
		}
	}
	if !found {
		return
	}
	cached.ips = reorderFirst(cached.ips, ip)
	s.dnsCache[host] = cached
}

func (s *Server) evictCachedHost(host string) {
	s.dnsMu.Lock()
	delete(s.dnsCache, host)
	s.dnsMu.Unlock()
}

func (s *Server) markBadIP(ip string) {
	if s.badIPTTL <= 0 {
		return
	}
	s.dnsMu.Lock()
	if s.badIPs == nil {
		s.badIPs = make(map[string]time.Time)
	}
	s.badIPs[ip] = time.Now().Add(s.badIPTTL)
	s.dnsMu.Unlock()
}

func (s *Server) clearBadIP(ip string) {
	s.dnsMu.Lock()
	delete(s.badIPs, ip)
	s.dnsMu.Unlock()
}

func (s *Server) partitionGoodBad(ips []string) (good, bad []string) {
	now := time.Now()
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	for _, ip := range ips {
		if exp, ok := s.badIPs[ip]; ok {
			if exp.After(now) {
				bad = append(bad, ip)
				continue
			}
			delete(s.badIPs, ip)
		}
		good = append(good, ip)
	}
	return good, bad
}

func (s *Server) resolveSystemDNS(ctx context.Context, host string) ([]string, error) {
	var collected []string
	var lastErr error

	// Query secondary TCP DNS servers first; stop as soon as a server returns at least
	// one non-cooling-down public IPv4 so unreachable resolvers (e.g. 119.29.29.29) are skipped.
	if len(s.dnsServers) > 1 {
		var qidBuf [2]byte
		if _, err := rand.Read(qidBuf[:]); err == nil {
			qid := binary.BigEndian.Uint16(qidBuf[:])
			if packet, err := buildDNSQuery(qid, host); err == nil {
				for _, serverAddr := range s.dnsServers[1:] {
					if ctx.Err() != nil {
						break
					}
					qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					ips, _, err := s.querySingleTCPDNS(qCtx, serverAddr, qid, packet)
					cancel()
					if err == nil {
						collected = append(collected, ips...)
						good, _ := s.partitionGoodBad(filterGlobalIPv4(collected))
						if len(good) > 0 {
							return good, nil
						}
					} else {
						lastErr = err
					}
				}
			}
		}
	}

	// Consult OS system resolver only if secondary TCP DNS servers yielded no fresh candidate.
	if ctx.Err() == nil {
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(rCtx, "ip4", host)
		cancel()
		if err == nil {
			for _, addr := range addrs {
				collected = append(collected, addr.String())
			}
		} else {
			lastErr = err
		}
	}

	out := filterGlobalIPv4(collected)
	if len(out) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("fallback DNS no public IPv4 address")
	}
	return out, nil
}

func (s *Server) resolveTCPDNS(ctx context.Context, host string) ([]string, error) {
	now := time.Now()
	s.dnsMu.Lock()
	if cached, ok := s.dnsCache[host]; ok && cached.expiresAt.After(now) && len(cached.ips) > 0 {
		copied := append([]string(nil), cached.ips...)
		s.dnsMu.Unlock()
		return copied, nil
	}
	s.dnsMu.Unlock()

	var qidBuf [2]byte
	if _, err := rand.Read(qidBuf[:]); err != nil {
		return nil, err
	}
	qid := binary.BigEndian.Uint16(qidBuf[:])
	packet, err := buildDNSQuery(qid, host)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, serverAddr := range s.dnsServers {
		ips, ttl, err := s.querySingleTCPDNS(ctx, serverAddr, qid, packet)
		if err == nil {
			s.cacheHostIPs(host, ips, ttl)
			return ips, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("TCP DNS resolution failed: %w", lastErr)
}

func (s *Server) querySingleTCPDNS(ctx context.Context, serverAddr string, qid uint16, packet []byte) ([]string, uint32, error) {
	dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	conn, err := s.dialFunc(dCtx, "tcp", serverAddr)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	frame := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(packet)))
	copy(frame[2:], packet)
	if _, err := conn.Write(frame); err != nil {
		return nil, 0, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, 0, errors.New("invalid DNS response length")
	}
	reply := make([]byte, respLen)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, 0, err
	}
	return parseDNSResponse(reply, qid)
}

func buildDNSQuery(qid uint16, host string) ([]byte, error) {
	labels := strings.Split(host, ".")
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

func skipDNSName(data []byte, pos int) (int, error) {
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

func parseDNSResponse(reply []byte, expectedQID uint16) ([]string, uint32, error) {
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
		pos, err = skipDNSName(reply, pos)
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
		pos, err = skipDNSName(reply, pos)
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

// ConnectivityResult summarizes an end-to-end probe through the local SOCKS5 proxy.
type ConnectivityResult struct {
	OK          bool   `json:"ok"`
	StatusCode  int    `json:"statusCode"`
	TLSVersion  string `json:"tlsVersion"`
	TLSVerified bool   `json:"tlsVerified"`
	LatencyMs   int64  `json:"latencyMs"`
	Target      string `json:"target"`
	Message     string `json:"message"`
}

// TestConnectivity probes https://api.nrd.nie.163.com/ via the local SOCKS5 proxy.
func TestConnectivity(ctx context.Context, port int) ConnectivityResult {
	const targetHost = "api.nrd.nie.163.com"
	res := ConnectivityResult{Target: "https://" + targetHost + "/"}
	start := time.Now()

	dialer := &net.Dialer{Timeout: 6 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		res.Message = fmt.Sprintf("无法连接本地代理 127.0.0.1:%d（请先启动代理）: %v", port, err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// SOCKS5 greeting (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		res.Message = fmt.Sprintf("SOCKS5 握手发送失败: %v", err)
		return res
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil || greetResp != [2]byte{0x05, 0x00} {
		res.Message = "SOCKS5 握手响应异常"
		return res
	}

	// SOCKS5 CONNECT using domain name (equivalent to curl --proxy socks5h://)
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, []byte(targetHost)...)
	req = append(req, 0x01, 0xbb) // port 443
	if _, err := conn.Write(req); err != nil {
		res.Message = fmt.Sprintf("SOCKS5 CONNECT 发送失败: %v", err)
		return res
	}
	var connResp [10]byte
	if _, err := io.ReadFull(conn, connResp[:]); err != nil {
		res.Message = fmt.Sprintf("SOCKS5 CONNECT 读取失败: %v", err)
		return res
	}
	if connResp[1] != 0x00 {
		res.Message = fmt.Sprintf("SOCKS5 代理拒绝或无法连接上游（状态码 0x%02x）", connResp[1])
		return res
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: targetHost,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.Message = fmt.Sprintf("TLS 握手或证书验证失败: %v", err)
		return res
	}
	state := tlsConn.ConnectionState()
	res.TLSVerified = true
	res.TLSVersion = tlsVersionName(state.Version)

	httpReq := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: UU-HDU-Desktop-Probe/1.0\r\nConnection: close\r\n\r\n", targetHost)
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
	res.Message = fmt.Sprintf("连接正常（HTTP %d，%s 证书校验通过，耗时 %d ms）", res.StatusCode, res.TLSVersion, res.LatencyMs)
	return res
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}
