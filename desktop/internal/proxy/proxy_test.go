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
	srv.resolveFn = func(ctx context.Context, host string) (string, error) {
		return "203.0.113.10", nil
	}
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

	// Build a minimal DNS response with one private IP (ignored) and one public IP (accepted)
	const qid uint16 = 0x1234
	q, err := buildDNSQuery(qid, "api.nrd.nie.163.com")
	if err != nil {
		t.Fatal(err)
	}
	resp := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // standard response, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 2)      // ANCOUNT = 2
	// Answer 1: pointer 0xc00c, A, IN, TTL=60, 10.0.0.1 (non-global, skipped)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 0, 0, 1)
	// Answer 2: pointer 0xc00c, A, IN, TTL=120, 114.114.114.114 (global, accepted)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 114, 114, 114, 114)

	ip, ttl, err := parseDNSResponse(resp, qid)
	if err != nil {
		t.Fatalf("parseDNSResponse failed: %v", err)
	}
	if ip != "114.114.114.114" || ttl != 120 {
		t.Fatalf("got ip=%s ttl=%d, want 114.114.114.114 ttl=120", ip, ttl)
	}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
