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

	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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
	conn2, ip2, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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

	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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
	conn2, ip2, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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

	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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

	_, _, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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

	_, _, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
	if err == nil || errors.Is(err, errDNSFailed) {
		t.Fatalf("expected dial error (not DNS error), got %v", err)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected dead IP to be dialed once, got %d", dialCount.Load())
	}

	// Literal private IPv4 must be rejected even if dialUpstream is called directly.
	if _, _, err := srv.dialUpstream(context.Background(), "127.0.0.1", 443, false); !errors.Is(err, errDNSFailed) {
		t.Fatalf("expected literal loopback rejection, got %v", err)
	}
}

func TestDialUpstreamLiteralIPFallsBackToLearnedHost(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		if host != "api.nrd.nie.163.com" {
			return nil, errors.New("unexpected host: " + host)
		}
		return []string{"123.58.184.232", "60.188.233.97"}, nil
	}
	srv.fallbackResolveFn = func(ctx context.Context, host string) ([]string, error) {
		return nil, errors.New("system DNS must not be consulted")
	}
	// Simulates an earlier TCP DNS answer for the UU domain.
	srv.learnIPHosts("api.nrd.nie.163.com", []string{"123.58.184.232", "60.188.233.97"})

	var dialed []string
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if strings.HasPrefix(addr, "123.58.184.232:") {
			return nil, errors.New("i/o timeout")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// UU 4.51 resolves DNS itself and hands the proxy a literal IPv4.
	conn, ip, err := srv.dialUpstream(context.Background(), "123.58.184.232", 443, false)
	if err != nil {
		t.Fatalf("literal IP failover failed: %v", err)
	}
	_ = conn.Close()
	if ip != "60.188.233.97" {
		t.Fatalf("got ip=%s, want 60.188.233.97", ip)
	}
	if len(dialed) != 2 || dialed[0] != "123.58.184.232:443" || dialed[1] != "60.188.233.97:443" {
		t.Fatalf("unexpected dials: %v", dialed)
	}
	if host, ok := srv.lookupFailedIPHost("123.58.184.232"); !ok || host != "api.nrd.nie.163.com" {
		t.Fatalf("unreachable literal IP should be cooled down with its host, got host=%q ok=%v", host, ok)
	}

	// Non-443 literal targets keep their original reachability rules.
	if _, _, err := srv.dialUpstream(context.Background(), "123.58.184.232", 8443, false); err == nil {
		t.Fatal("non-443 literal IP must not be redirected through an allowed domain")
	}
}

func TestDialUpstreamLiteralIPWithoutLearnedHostKeepsOriginalError(t *testing.T) {
	srv := NewServer(nil)
	srv.attemptTimeout = time.Second
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("i/o timeout")
	}

	// No earlier TCP DNS answer exists, so the literal IP has nothing to fall back to.
	if _, _, err := srv.dialUpstream(context.Background(), "123.58.184.232", 443, false); err == nil {
		t.Fatal("expected the original dial error when no host mapping is known")
	}
	if _, ok := srv.lookupFailedIPHost("123.58.184.232"); ok {
		t.Fatal("no cooldown/host mapping should be recorded without a learned host")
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
	conn, ip, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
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
	conn2, ip2, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
	if err != nil || ip2 != "60.188.233.97" {
		t.Fatalf("second dial after cache expiry failed: ip=%s err=%v", ip2, err)
	}
	_ = conn2.Close()
	if len(dialed) != 1 || dialed[0] != "60.188.233.97:443" {
		t.Fatalf("expected cooling-down dead IP to be skipped, got dialed=%v", dialed)
	}

	// Literal dead IPv4:443 learned from api.nrd.nie.163.com must fail over via healthy domain IP.
	dialed = nil
	connLit, ipLit, err := srv.dialUpstream(context.Background(), "123.58.184.232", 443, true)
	if err != nil || ipLit != "60.188.233.97" {
		t.Fatalf("literal dead IP failover failed: ip=%s err=%v", ipLit, err)
	}
	_ = connLit.Close()
	if len(dialed) != 1 || dialed[0] != "60.188.233.97:443" {
		t.Fatalf("expected literal dead IP to redirect to healthy IP, got dialed=%v", dialed)
	}

	// Last-resort recovery: if fallback has no other IP and primary recovered, deferred bad IP is still retried.
	srv.evictCachedHost("api.nrd.nie.163.com")
	fallbackIPs = nil
	failPrimary = false
	dialed = nil
	conn3, ip3, err := srv.dialUpstream(context.Background(), "api.nrd.nie.163.com", 443, false)
	if err != nil || ip3 != "123.58.184.232" {
		t.Fatalf("expected last-resort recovery of cooled-down IP, got ip=%s err=%v", ip3, err)
	}
	_ = conn3.Close()
	if len(dialed) != 1 || dialed[0] != "123.58.184.232:443" {
		t.Fatalf("unexpected recovery dial sequence: %v", dialed)
	}
}

func TestIsP2PAllowedIP(t *testing.T) {
	allowed := []string{"1.1.1.1", "10.28.186.166", "172.16.0.5", "192.168.1.10", "100.64.0.1"}
	for _, s := range allowed {
		if !IsP2PAllowedIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected %s to be allowed in P2P mode", s)
		}
	}
	rejected := []string{"127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "2001:4860:4860::8888"}
	for _, s := range rejected {
		if IsP2PAllowedIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected %s to be rejected in P2P mode", s)
		}
	}
}

func TestSOCKS5UDPAndP2PRejectedByDefault(t *testing.T) {
	srv := NewServer(nil)
	srv.splitDelay = 0
	var dialed atomic.Bool
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("should not dial")
	}
	if err := srv.Start(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	checkRejected := func(name string, req []byte) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
		if err != nil {
			t.Fatalf("%s: dial proxy: %v", name, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
			t.Fatalf("%s: greet failed: %v %x", name, err, greet)
		}
		_, _ = conn.Write(req)
		var resp [10]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			t.Fatalf("%s: read resp: %v", name, err)
		}
		if resp[0] != 0x05 || resp[1] != 0x02 {
			t.Fatalf("%s: expected 0x05 0x02 rejection, got %x", name, resp[:2])
		}
	}

	// UDP ASSOCIATE (CMD=0x03)
	checkRejected("udp-associate-default", []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	// Private IP + non-443 port (10.28.186.166:52146)
	checkRejected("p2p-lan-default", []byte{0x05, 0x01, 0x00, 0x01, 10, 28, 186, 166, 0xcb, 0xb2})
	if dialed.Load() {
		t.Fatal("upstream dial must not be invoked when P2P mode is disabled")
	}
}

func TestSOCKS5P2PConnectDirectRelayAndLoopbackRejection(t *testing.T) {
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()

	// Mock P2P peer: echoes raw bytes (starts with 0x16 to prove non-443 skips TLS split!)
	rawPayload := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 'P', '2', 'P', '!'}
	gotCh := make(chan []byte, 1)
	go func() {
		uconn, err := upstreamLn.Accept()
		if err != nil {
			return
		}
		defer uconn.Close()
		_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(rawPayload))
		if _, err := io.ReadFull(uconn, buf); err != nil {
			return
		}
		gotCh <- buf
		_, _ = uconn.Write([]byte("P2P_OK"))
	}()

	srv := NewServer(nil)
	srv.SetEnableP2P(true)
	srv.splitDelay = 0
	var dialedAddr string
	srv.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedAddr = addr
		return net.DialTimeout("tcp", upstreamLn.Addr().String(), 2*time.Second)
	}
	if err := srv.Start(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// 1. Loopback must STILL be rejected even with P2P enabled.
	cBad, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cBad.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cBad.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	_, _ = io.ReadFull(cBad, greet[:])
	_, _ = cBad.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0xcb, 0xb2})
	var respBad [10]byte
	_, _ = io.ReadFull(cBad, respBad[:])
	_ = cBad.Close()
	if respBad[1] != 0x02 {
		t.Fatalf("loopback must remain rejected in P2P mode, got 0x%02x", respBad[1])
	}

	// 2. Private LAN P2P target 10.28.186.166:52146 must succeed with direct raw relay.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(conn, greet[:])
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 10, 28, 186, 166, 0xcb, 0xb2})
	var resp [10]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
		t.Fatalf("P2P connect failed: %v %x", err, resp)
	}
	if _, err := conn.Write(rawPayload); err != nil {
		t.Fatal(err)
	}
	got := <-gotCh
	if !bytes.Equal(got, rawPayload) {
		t.Fatalf("non-443 P2P payload was modified: got %x want %x", got, rawPayload)
	}
	if dialedAddr != "10.28.186.166:52146" {
		t.Fatalf("unexpected dialedAddr=%s", dialedAddr)
	}
	reply := make([]byte, len("P2P_OK"))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "P2P_OK" {
		t.Fatalf("unexpected P2P reply: %v %q", err, string(reply))
	}
}

func TestSOCKS5UDPAssociateRelayAndSecurity(t *testing.T) {
	// Mock UDP echo server on loopback.
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)

	var echoedCount atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echoedCount.Add(1)
			_, _ = echoConn.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), src)
		}
	}()

	srv := NewServer(nil)
	srv.SetEnableP2P(true)
	srv.udpSendTargetFn = func(dst *net.UDPAddr) *net.UDPAddr {
		return echoAddr
	}
	if err := srv.Start(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	tcpConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(srv.Stats().Port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(3 * time.Second))

	_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(tcpConn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("greet failed: %v %x", err, greet)
	}
	_, _ = tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var resp [10]byte
	if _, err := io.ReadFull(tcpConn, resp[:]); err != nil || resp[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: %v %x", err, resp)
	}
	relayPort := int(binary.BigEndian.Uint16(resp[8:10]))
	if relayPort <= 0 {
		t.Fatalf("invalid relay port: %d", relayPort)
	}

	clientUDP, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	_ = clientUDP.SetDeadline(time.Now().Add(2 * time.Second))

	// 1. Disallowed loopback target & fragmented packet must be dropped (not forwarded).
	badLoopback := buildSOCKS5UDPPacket(net.IPv4(127, 0, 0, 1).To4(), 52146, []byte("BAD_LOOPBACK"))
	_, _ = clientUDP.Write(badLoopback)
	badFrag := buildSOCKS5UDPPacket(net.IPv4(10, 28, 186, 166).To4(), 52146, []byte("BAD_FRAG"))
	badFrag[2] = 0x01 // FRAG != 0
	_, _ = clientUDP.Write(badFrag)

	// 2. Valid P2P UDP packet to 10.28.186.166:52146 must be relayed and echoed back.
	goodPkt := buildSOCKS5UDPPacket(net.IPv4(10, 28, 186, 166).To4(), 52146, []byte("HELLO_UDP"))
	if _, err := clientUDP.Write(goodPkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := clientUDP.Read(buf)
	if err != nil {
		t.Fatalf("read UDP echo failed: %v", err)
	}
	_, _, payload, ok := parseSOCKS5UDPPacket(buf[:n])
	if !ok || string(payload) != "ECHO:HELLO_UDP" {
		t.Fatalf("unexpected UDP echo payload: ok=%v payload=%q", ok, string(payload))
	}
	if echoedCount.Load() != 1 {
		t.Fatalf("expected only 1 valid datagram forwarded, got %d", echoedCount.Load())
	}

	// 3. Domain UDP (ATYP=0x03): disallowed domain must be dropped; allowed domain must resolve & relay.
	srv.resolveFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"114.114.114.114"}, nil
	}
	badDomain := append([]byte{0x00, 0x00, 0x00, 0x03, byte(len("example.com"))}, []byte("example.com")...)
	badDomain = append(badDomain, 0x01, 0xbb)
	badDomain = append(badDomain, []byte("BAD_DOMAIN")...)
	_, _ = clientUDP.Write(badDomain)

	goodDomainHost := "relay.nrd.nie.163.com"
	goodDomain := append([]byte{0x00, 0x00, 0x00, 0x03, byte(len(goodDomainHost))}, []byte(goodDomainHost)...)
	goodDomain = append(goodDomain, 0x01, 0xbb)
	goodDomain = append(goodDomain, []byte("HELLO_DOM")...)
	if _, err := clientUDP.Write(goodDomain); err != nil {
		t.Fatal(err)
	}
	n, err = clientUDP.Read(buf)
	if err != nil {
		t.Fatalf("read domain UDP echo failed: %v", err)
	}
	_, _, payload, ok = parseSOCKS5UDPPacket(buf[:n])
	if !ok || string(payload) != "ECHO:HELLO_DOM" {
		t.Fatalf("unexpected domain UDP echo payload: ok=%v payload=%q", ok, string(payload))
	}
	if echoedCount.Load() != 2 {
		t.Fatalf("expected 2 valid datagrams forwarded, got %d", echoedCount.Load())
	}

	// 4. Disabling P2P at runtime must immediately tear down the active UDP association.
	srv.SetEnableP2P(false)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Stats().ActiveConns == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.Stats().ActiveConns; got != 0 {
		t.Fatalf("expected active UDP association to close when P2P disabled, ActiveConns=%d", got)
	}
	_ = tcpConn.Close()
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
