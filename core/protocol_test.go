package core

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestAllowedHostAndIPFilters(t *testing.T) {
	if !AllowedHost("api.nrd.nie.163.com") || !AllowedHost("gameviewer.com.") {
		t.Fatal("expected UU domains to be allowed")
	}
	if AllowedHost("example.com") || AllowedHost("fake163.com") {
		t.Fatal("expected unrelated domains to be rejected")
	}
	if !IsGlobalIP(netip.MustParseAddr("114.114.114.114")) {
		t.Fatal("expected public IPv4 to be global")
	}
	for _, nonGlobal := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "198.18.0.1", "169.254.1.1"} {
		if IsGlobalIP(netip.MustParseAddr(nonGlobal)) {
			t.Fatalf("expected %s to be rejected by IsGlobalIP", nonGlobal)
		}
	}
	if !IsP2PAllowedIP(netip.MustParseAddr("10.1.2.3")) || !IsP2PAllowedIP(netip.MustParseAddr("100.64.0.5")) {
		t.Fatal("expected RFC1918 and CGNAT IPv4 to be allowed in P2P mode")
	}
	if IsP2PAllowedIP(netip.MustParseAddr("127.0.0.1")) || IsP2PAllowedIP(netip.MustParseAddr("198.18.0.1")) || IsP2PAllowedIP(netip.MustParseAddr("2001:4860:4860::8888")) {
		t.Fatal("expected loopback, benchmark, and IPv6 to be rejected in P2P mode")
	}
}

func TestDNSQuestionAndResponseRoundTrip(t *testing.T) {
	query, err := BuildDNSQuery(0x1234, "api.nrd.nie.163.com")
	if err != nil {
		t.Fatalf("BuildDNSQuery: %v", err)
	}
	q, err := ParseDNSQuestion(query)
	if err != nil {
		t.Fatalf("ParseDNSQuestion: %v", err)
	}
	if q.QID != 0x1234 || q.Name != "api.nrd.nie.163.com" || q.QType != 1 || q.QClass != 1 {
		t.Fatalf("unexpected parsed question: %+v", q)
	}

	reply := BuildDNSAResponse(query, q.QuestionEnd, []netip.Addr{
		netip.MustParseAddr("115.236.121.1"),
		netip.MustParseAddr("115.236.121.2"),
	}, 120)
	ips, ttl, err := ParseDNSResponse(reply, 0x1234)
	if err != nil {
		t.Fatalf("ParseDNSResponse: %v", err)
	}
	if ttl != 120 || len(ips) != 2 || ips[0] != "115.236.121.1" || ips[1] != "115.236.121.2" {
		t.Fatalf("unexpected DNS roundtrip: ips=%v ttl=%d", ips, ttl)
	}

	empty := BuildDNSEmptyResponse(query, q.QuestionEnd)
	if binary.BigEndian.Uint16(empty[6:8]) != 0 {
		t.Fatalf("expected 0 answers in empty response, got %d", binary.BigEndian.Uint16(empty[6:8]))
	}
	if binary.BigEndian.Uint16(empty[2:4])&0x800f != 0x8000 {
		t.Fatalf("expected QR=1 and RCODE=0, got flags=0x%04x", binary.BigEndian.Uint16(empty[2:4]))
	}
}

func TestForwardInitialSplitsClientHelloPreservingBytes(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	go func() {
		tlsConn := tls.Client(clientSide, &tls.Config{ServerName: "api.nrd.nie.163.com"})
		_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
		_ = tlsConn.Handshake()
	}()

	var hdr [5]byte
	if _, err := io.ReadFull(serverSide, hdr[:]); err != nil {
		t.Fatalf("read header: %v", err)
	}
	size := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, size)
	if _, err := io.ReadFull(serverSide, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	_ = serverSide.Close()

	orig := append(hdr[:], payload...)
	var out bytes.Buffer
	if err := ForwardInitial(bytes.NewReader(orig), nil, &out, 0); err != nil {
		t.Fatalf("ForwardInitial: %v", err)
	}
	got := out.Bytes()
	if len(got) != len(orig)+5 {
		t.Fatalf("expected %d bytes, got %d", len(orig)+5, len(got))
	}
	if binary.BigEndian.Uint16(got[3:5]) != 1 {
		t.Fatalf("expected first record length 1, got %d", binary.BigEndian.Uint16(got[3:5]))
	}
	reassembled := append([]byte{got[5]}, got[11:]...)
	if !bytes.Equal(reassembled, payload) {
		t.Fatal("reassembled ClientHello payload does not match original")
	}
}
