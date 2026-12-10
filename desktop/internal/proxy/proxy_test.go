package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// captureClientHello obtains a real Go crypto/tls ClientHello record for serverName.
func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	errCh := make(chan error, 1)
	go func() {
		tlsConn := tls.Client(clientSide, &tls.Config{ServerName: serverName})
		_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
		errCh <- tlsConn.Handshake()
	}()

	var hdr [5]byte
	if _, err := io.ReadFull(serverSide, hdr[:]); err != nil {
		t.Fatalf("read TLS header: %v", err)
	}
	size := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, size)
	if _, err := io.ReadFull(serverSide, payload); err != nil {
		t.Fatalf("read TLS payload: %v", err)
	}
	_ = serverSide.Close()
	<-errCh

	out := make([]byte, 5+size)
	copy(out[:5], hdr[:])
	copy(out[5:], payload)
	return out
}

func TestForwardInitialSplitsTLSClientHelloPreservingBytes(t *testing.T) {
	original := captureClientHello(t, "api.nrd.nie.163.com")
	originalSize := int(binary.BigEndian.Uint16(original[3:5]))

	src, adapterIn := net.Pipe()
	defer src.Close()
	defer adapterIn.Close()

	var out bytes.Buffer
	writeErr := make(chan error, 1)
	go func() {
		_, err := src.Write(original)
		writeErr <- err
	}()

	if err := ForwardInitial(adapterIn, adapterIn, &out, 0); err != nil {
		t.Fatalf("ForwardInitial failed: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write original failed: %v", err)
	}

	actual := out.Bytes()
	if len(actual) != len(original)+5 {
		t.Fatalf("expected length %d, got %d", len(original)+5, len(actual))
	}
	if !bytes.Equal(actual[:3], original[:3]) {
		t.Fatalf("first record header prefix mismatch: got %x want %x", actual[:3], original[:3])
	}
	if got := binary.BigEndian.Uint16(actual[3:5]); got != 1 {
		t.Fatalf("first record payload length = %d, want 1", got)
	}
	if !bytes.Equal(actual[6:9], original[:3]) {
		t.Fatalf("second record header prefix mismatch: got %x want %x", actual[6:9], original[:3])
	}
	if got := int(binary.BigEndian.Uint16(actual[9:11])); got != originalSize-1 {
		t.Fatalf("second record payload length = %d, want %d", got, originalSize-1)
	}

	reassembled := append([]byte{actual[5]}, actual[11:]...)
	if !bytes.Equal(reassembled, original[5:]) {
		t.Fatal("reassembled ClientHello payload differs from original")
	}
	if !bytes.Contains(reassembled, []byte("api.nrd.nie.163.com")) {
		t.Fatal("reassembled ClientHello missing SNI")
	}
}

func TestSOCKS5RejectsLoopbackWithoutUpstream(t *testing.T) {
	srv := NewServer(nil)
	srv.splitDelay = 0
	var dialed atomic.Bool
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("should not dial")
	}
	if err := srv.Start(0); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		t.Fatal(err)
	}
	if greet != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected greeting response: %x", greet)
	}

	// Request 127.0.0.1:443
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb}); err != nil {
		t.Fatal(err)
	}
	var resp [10]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0x05 || resp[1] != 0x02 {
		t.Fatalf("expected SOCKS5 rejection 0502, got %x", resp[:2])
	}
	if dialed.Load() {
		t.Fatal("upstream dial should not be called for loopback target")
	}
}

func TestHTTPConnectRejectsUnrelatedDomain(t *testing.T) {
	srv := NewServer(nil)
	srv.splitDelay = 0
	var dialed atomic.Bool
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("should not dial")
	}
	if err := srv.Start(0); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 403") {
		t.Fatalf("expected 403, got %q", line)
	}
	if dialed.Load() {
		t.Fatal("upstream dial should not be called for unrelated domain")
	}
}

func TestSOCKS5TunnelSplitsClientHelloAndRelays(t *testing.T) {
	original := captureClientHello(t, "api.nrd.nie.163.com")

	// Mock upstream listener
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()

	receivedCh := make(chan []byte, 1)
	go func() {
		uconn, err := upstreamLn.Accept()
		if err != nil {
			return
		}
		defer uconn.Close()
		_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(original)+5)
		if _, err := io.ReadFull(uconn, buf); err != nil {
			return
		}
		receivedCh <- buf
		_, _ = uconn.Write([]byte("UPSTREAM_OK"))
	}()

	srv := NewServer(nil)
	srv.splitDelay = 0
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"114.114.114.114"}, nil
	}
	srv.fallbackResolveFn = nil
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.DialTimeout("tcp", upstreamLn.Addr().String(), 2*time.Second)
	}
	if err := srv.Start(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// SOCKS5 handshake
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("handshake failed: %v %x", err, greet)
	}

	host := "api.nrd.nie.163.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...)
	req = append(req, 0x01, 0xbb)
	_, _ = conn.Write(req)

	var resp [10]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
		t.Fatalf("SOCKS5 connect failed: %v %x", err, resp)
	}

	// Send ClientHello and expect UPSTREAM_OK back
	if _, err := conn.Write(original); err != nil {
		t.Fatal(err)
	}
	gotUpstream := <-receivedCh
	if len(gotUpstream) != len(original)+5 {
		t.Fatalf("upstream received %d bytes, want %d", len(gotUpstream), len(original)+5)
	}
	if binary.BigEndian.Uint16(gotUpstream[3:5]) != 1 {
		t.Fatalf("expected first TLS record length 1, got %d", binary.BigEndian.Uint16(gotUpstream[3:5]))
	}

	reply := make([]byte, len("UPSTREAM_OK"))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read relay reply: %v", err)
	}
	if string(reply) != "UPSTREAM_OK" {
		t.Fatalf("got %q, want UPSTREAM_OK", string(reply))
	}
}

func TestIsGlobalIPAndDNSParser(t *testing.T) {
	if IsGlobalIP(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("127.0.0.1 must not be global")
	}
	if IsGlobalIP(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("10.0.0.1 must not be global")
	}
	if IsGlobalIP(netip.MustParseAddr("100.64.0.1")) {
		t.Fatal("100.64.0.1 (CGNAT) must not be global")
	}
	if !IsGlobalIP(netip.MustParseAddr("223.5.5.5")) {
		t.Fatal("223.5.5.5 must be global")
	}

	// Build a minimal DNS response with one private IP (ignored), two public IPs, and a duplicate public IP (deduplicated)
	const qid uint16 = 0x1234
	q, err := buildDNSQuery(qid, "api.nrd.nie.163.com")
	if err != nil {
		t.Fatal(err)
	}
	resp := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // standard response, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 4)      // ANCOUNT = 4
	// Answer 1: pointer 0xc00c, A, IN, TTL=60, 10.0.0.1 (non-global, skipped)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 0, 0, 1)
	// Answer 2: pointer 0xc00c, A, IN, TTL=120, 114.114.114.114 (global, accepted)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 114, 114, 114, 114)
	// Answer 3: pointer 0xc00c, A, IN, TTL=90, 223.5.5.5 (global, accepted)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5a, 0x00, 0x04, 223, 5, 5, 5)
	// Answer 4: duplicate 114.114.114.114 (deduplicated)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 114, 114, 114, 114)

	ips, ttl, err := parseDNSResponse(resp, qid)
	if err != nil {
		t.Fatalf("parseDNSResponse failed: %v", err)
	}
	if len(ips) != 2 || ips[0] != "114.114.114.114" || ips[1] != "223.5.5.5" || ttl != 90 {
		t.Fatalf("got ips=%v ttl=%d, want [114.114.114.114 223.5.5.5] ttl=90", ips, ttl)
	}
}

func TestDialUpstreamFailoverAcrossMultiIPAndPromotesCache(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.cacheHostIPs("api.nrd.nie.163.com", []string{"1.1.1.1", "8.8.8.8"}, 120)
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		t.Fatal("fallback resolver should not be called when second primary IP succeeds")
		return nil, nil
	}

	var dialed []string
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr == "1.1.1.1:443" {
			return nil, errors.New("i/o timeout")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil {
		t.Fatalf("dialUpstream failed: %v", err)
	}
	_ = conn.Close()
	if ip != "8.8.8.8" {
		t.Fatalf("got ip=%s, want 8.8.8.8", ip)
	}
	if len(dialed) != 2 || dialed[0] != "1.1.1.1:443" || dialed[1] != "8.8.8.8:443" {
		t.Fatalf("unexpected dial sequence: %v", dialed)
	}

	// Next dial should try promoted IP 8.8.8.8 first.
	dialed = nil
	conn2, ip2, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil {
		t.Fatalf("second dialUpstream failed: %v", err)
	}
	_ = conn2.Close()
	if ip2 != "8.8.8.8" || len(dialed) != 1 || dialed[0] != "8.8.8.8:443" {
		t.Fatalf("expected direct dial to promoted IP, got ip=%s dialed=%v", ip2, dialed)
	}
}

func TestDialUpstreamFallsBackToSystemDNSWhenPrimaryIPUnreachable(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	var primaryCalls atomic.Int32
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		srv.dnsMu.Lock()
		if cached, ok := srv.dnsCache[host]; ok && cached.expiresAt.After(time.Now()) {
			ips := append([]string(nil), cached.ips...)
			srv.dnsMu.Unlock()
			return ips, nil
		}
		srv.dnsMu.Unlock()
		primaryCalls.Add(1)
		ips := []string{"123.58.184.232"}
		srv.cacheHostIPs(host, ips, 120)
		return ips, nil
	}
	var fallbackCalls atomic.Int32
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		fallbackCalls.Add(1)
		return []string{"127.0.0.1", "124.160.141.98"}, nil
	}

	var dialed []string
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr == "123.58.184.232:443" {
			return nil, errors.New("i/o timeout")
		}
		if addr == "127.0.0.1:443" {
			t.Fatal("non-global IP from fallback DNS must never be dialed")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil {
		t.Fatalf("dialUpstream fallback failed: %v", err)
	}
	_ = conn.Close()
	if ip != "124.160.141.98" {
		t.Fatalf("got ip=%s, want 124.160.141.98", ip)
	}
	if fallbackCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback call, got %d", fallbackCalls.Load())
	}

	// Next dial should hit cached fallback IP directly without dialing dead IP again.
	dialed = nil
	conn2, ip2, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil {
		t.Fatalf("second dialUpstream failed: %v", err)
	}
	_ = conn2.Close()
	if ip2 != "124.160.141.98" || len(dialed) != 1 || dialed[0] != "124.160.141.98:443" {
		t.Fatalf("expected cached fallback IP, got ip=%s dialed=%v", ip2, dialed)
	}
	if fallbackCalls.Load() != 1 || primaryCalls.Load() != 1 {
		t.Fatalf("expected 1 primary and 1 fallback call on cache hit, got primary=%d fallback=%d", primaryCalls.Load(), fallbackCalls.Load())
	}
}

func TestDialUpstreamFallsBackToSystemDNSWhenPrimaryDNSFails(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		return nil, errors.New("TCP DNS resolution failed: i/o timeout")
	}
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"10.0.0.1", "100.64.0.1", "112.13.123.98"}, nil
	}

	var dialed []string
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil {
		t.Fatalf("dialUpstream failed: %v", err)
	}
	_ = conn.Close()
	if ip != "112.13.123.98" || len(dialed) != 1 || dialed[0] != "112.13.123.98:443" {
		t.Fatalf("got ip=%s dialed=%v, want 112.13.123.98", ip, dialed)
	}
}

func TestDialUpstreamRejectsNonGlobalFallbackIPs(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		return nil, errors.New("TCP DNS resolution failed")
	}
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"127.0.0.1", "10.0.0.2", "192.168.1.1", "100.64.0.5"}, nil
	}
	var dialed atomic.Bool
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("must not dial non-global IP")
	}

	_, _, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if !errors.Is(err, errDNSFailed) {
		t.Fatalf("expected errDNSFailed, got %v", err)
	}
	if dialed.Load() {
		t.Fatal("must not dial any non-global IP")
	}
}

func TestDialUpstreamSkipsDuplicateFallbackIPAndRejectsLiteralPrivateIP(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"123.58.184.232"}, nil
	}
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"123.58.184.232"}, nil
	}
	var dialCount atomic.Int32
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCount.Add(1)
		return nil, errors.New("i/o timeout")
	}

	_, _, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err == nil || errors.Is(err, errDNSFailed) {
		t.Fatalf("expected dial error (not DNS error), got %v", err)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected dead IP to be dialed once, got %d", dialCount.Load())
	}

	// Literal private IPv4 must be rejected even if dialUpstream is called directly.
	if _, _, err := srv.dialUpstream(context.Background(), "127.0.0.1", 443); !errors.Is(err, errDNSFailed) {
		t.Fatalf("expected literal loopback rejection, got %v", err)
	}
}

func TestSOCKS5ErrorCodesDistinguishDNSAndDialFailure(t *testing.T) {
	runCase := func(name string, resolveErr bool, wantCode byte) {
		t.Helper()
		srv := NewServer(nil)
		srv.splitDelay = 0
		srv.attemptTimeout = time.Second
		if resolveErr {
			srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
				return nil, errors.New("TCP DNS failed")
			}
			srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
				return nil, errors.New("system DNS failed")
			}
		} else {
			srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
				return []string{"123.58.184.232"}, nil
			}
			srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
				return []string{"124.160.141.98"}, nil
			}
		}
		srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("i/o timeout")
		}
		if err := srv.Start(0); err != nil {
			t.Fatalf("%s: Start failed: %v", name, err)
		}
		defer srv.Stop()

		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
		if err != nil {
			t.Fatalf("%s: dial proxy: %v", name, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
			t.Fatalf("%s: handshake failed: %v %x", name, err, greet)
		}
		host := "api.nrd.nie.163.com"
		req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...)
		req = append(req, 0x01, 0xbb)
		_, _ = conn.Write(req)

		var resp [10]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			t.Fatalf("%s: read response: %v", name, err)
		}
		if resp[0] != 0x05 || resp[1] != wantCode {
			t.Fatalf("%s: got SOCKS5 code 0x%02x, want 0x%02x", name, resp[1], wantCode)
		}
	}

	runCase("dns-fail", true, 0x04)
	runCase("dial-fail", false, 0x05)
}

func TestDialUpstreamSkipsCoolingDownDeadIPAndRetriesOnRecovery(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.badIPTTL = 5 * time.Minute
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"123.58.184.232"}, nil
	}
	fallbackIPs := []string{"60.188.233.97"}
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		return fallbackIPs, nil
	}

	var dialed []string
	failPrimary := true
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr == "123.58.184.232:443" && failPrimary {
			return nil, errors.New("i/o timeout")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// First dial hits dead IP, marks it bad, falls back to 60.188.233.97.
	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil || ip != "60.188.233.97" {
		t.Fatalf("first dial failed: ip=%s err=%v", ip, err)
	}
	_ = conn.Close()
	if len(dialed) != 2 || dialed[0] != "123.58.184.232:443" || dialed[1] != "60.188.233.97:443" {
		t.Fatalf("unexpected first dial sequence: %v", dialed)
	}

	// Simulate DNS cache expiry: dead IP is still cooling down, so it must be skipped without dialing!
	srv.evictCachedHost("api.nrd.nie.163.com")
	dialed = nil
	conn2, ip2, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil || ip2 != "60.188.233.97" {
		t.Fatalf("second dial after cache expiry failed: ip=%s err=%v", ip2, err)
	}
	_ = conn2.Close()
	if len(dialed) != 1 || dialed[0] != "60.188.233.97:443" {
		t.Fatalf("expected cooling-down dead IP to be skipped, got dialed=%v", dialed)
	}

	// Last-resort recovery: if fallback has no other IP and primary recovered, deferred bad IP is still retried.
	srv.evictCachedHost("api.nrd.nie.163.com")
	fallbackIPs = nil
	failPrimary = false
	dialed = nil
	conn3, ip3, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443)
	if err != nil || ip3 != "123.58.184.232" {
		t.Fatalf("expected last-resort recovery of cooled-down IP, got ip=%s err=%v", ip3, err)
	}
	_ = conn3.Close()
	if len(dialed) != 1 || dialed[0] != "123.58.184.232:443" {
		t.Fatalf("unexpected recovery dial sequence: %v", dialed)
	}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
