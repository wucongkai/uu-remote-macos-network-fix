package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"

	"github.com/wucongkai/uu-remote-macos-network-fix/core"
)

// pairedTUN creates a simulated Android client stack connected packet-for-packet to an Engine.
type pairedTUN struct {
	clientStack *stack.Stack
	clientEP    *channel.Endpoint
	engineEP    *channel.Endpoint
	cancel      context.CancelFunc
}

func newPairedTUN(t *testing.T) *pairedTUN {
	t.Helper()
	clientEP := channel.New(256, 1500, "")
	engineEP := channel.New(256, 1500, "")

	clientStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := clientStack.CreateNIC(1, clientEP); err != nil {
		t.Fatalf("client CreateNIC: %v", err)
	}
	if err := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{198, 18, 0, 1}),
			PrefixLen: 30,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress v4: %v", err)
	}
	if err := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom16([16]byte{0xfd, 0x00, 0x02, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			PrefixLen: 128,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress v6: %v", err)
	}
	clientStack.SetRouteTable([]tcpip.Route{
		{Destination: headerSubnetV4(), NIC: 1},
		{Destination: headerSubnetV6(), NIC: 1},
	})

	ctx, cancel := context.WithCancel(context.Background())
	pump := func(src, dst *channel.Endpoint) {
		for {
			pkt := src.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := append([]byte(nil), v.AsSlice()...)
			v.Release()
			proto := pkt.NetworkProtocolNumber
			pkt.DecRef()
			if len(raw) == 0 {
				continue
			}
			clone := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			dst.InjectInbound(proto, clone)
			clone.DecRef()
		}
	}
	go pump(clientEP, engineEP)
	go pump(engineEP, clientEP)

	return &pairedTUN{
		clientStack: clientStack,
		clientEP:    clientEP,
		engineEP:    engineEP,
		cancel:      cancel,
	}
}

func (p *pairedTUN) close() {
	p.cancel()
	p.clientEP.Close()
	p.engineEP.Close()
	p.clientStack.Close()
}

func startMockTCPDNSServer(t *testing.T, answers map[string][]netip.Addr) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock TCP DNS: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lbuf [2]byte
				if _, err := io.ReadFull(c, lbuf[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				parsed, err := core.ParseDNSQuestion(q)
				if err != nil {
					return
				}
				ips := answers[parsed.Name]
				var reply []byte
				if len(ips) > 0 {
					reply = core.BuildDNSAResponse(q, parsed.QuestionEnd, ips, 60)
				} else {
					reply = core.BuildDNSEmptyResponse(q, parsed.QuestionEnd)
				}
				frame := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
				copy(frame[2:], reply)
				_, _ = c.Write(frame)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func buildAAAAQuery(qid uint16, host string) []byte {
	q, _ := core.BuildDNSQuery(qid, host)
	// Change QTYPE from A (1) to AAAA (28) at questionEnd-4..questionEnd-2.
	binary.BigEndian.PutUint16(q[len(q)-4:len(q)-2], dnsTypeAAAA)
	return q
}

func TestDNSInterceptionAAndSuppressesAAAA(t *testing.T) {
	dnsAddr := startMockTCPDNSServer(t, map[string][]netip.Addr{
		"api.nrd.nie.163.com": {netip.MustParseAddr("115.236.121.88")},
	})

	tun := newPairedTUN(t)
	defer tun.close()

	eng := NewEngine(Options{
		DNSServers: []string{dnsAddr},
		DialFunc:   (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	})
	if err := eng.StartWithEndpoint(tun.engineEP, nil); err != nil {
		t.Fatalf("StartWithEndpoint: %v", err)
	}
	defer eng.Stop()

	dnsDst := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}

	// 1) A query via UDP:53 should return 115.236.121.88 from mock TCP DNS.
	uconn, err := gonet.DialUDP(tun.clientStack, nil, dnsDst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP DNS A: %v", err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))

	aQuery, err := core.BuildDNSQuery(0x2233, "api.nrd.nie.163.com")
	if err != nil {
		t.Fatalf("BuildDNSQuery: %v", err)
	}
	if _, err := uconn.Write(aQuery); err != nil {
		t.Fatalf("write A query: %v", err)
	}
	buf := make([]byte, 1500)
	n, err := uconn.Read(buf)
	if err != nil {
		t.Fatalf("read A reply: %v", err)
	}
	ips, _, err := core.ParseDNSResponse(buf[:n], 0x2233)
	if err != nil || len(ips) != 1 || ips[0] != "115.236.121.88" {
		t.Fatalf("unexpected A reply: ips=%v err=%v", ips, err)
	}
	if host, ok := eng.lookupHostForIP("115.236.121.88"); !ok || host != "api.nrd.nie.163.com" {
		t.Fatalf("expected ipToHost cache for 115.236.121.88, got ok=%v host=%q", ok, host)
	}

	// 2) AAAA query via UDP:53 should return empty NOERROR (0 answers).
	uconn2, err := gonet.DialUDP(tun.clientStack, nil, dnsDst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP DNS AAAA: %v", err)
	}
	defer uconn2.Close()
	_ = uconn2.SetDeadline(time.Now().Add(3 * time.Second))

	aaaaQuery := buildAAAAQuery(0x4455, "api.nrd.nie.163.com")
	if _, err := uconn2.Write(aaaaQuery); err != nil {
		t.Fatalf("write AAAA query: %v", err)
	}
	n, err = uconn2.Read(buf)
	if err != nil {
		t.Fatalf("read AAAA reply: %v", err)
	}
	if binary.BigEndian.Uint16(buf[0:2]) != 0x4455 || binary.BigEndian.Uint16(buf[6:8]) != 0 {
		t.Fatalf("expected empty NOERROR for AAAA, got qid=0x%04x ancount=%d",
			binary.BigEndian.Uint16(buf[0:2]), binary.BigEndian.Uint16(buf[6:8]))
	}
}

func captureRawClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		tc := tls.Client(c, &tls.Config{ServerName: serverName})
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		_ = tc.Handshake()
	}()
	var hdr [5]byte
	if _, err := io.ReadFull(s, hdr[:]); err != nil {
		t.Fatalf("read ClientHello hdr: %v", err)
	}
	size := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, size)
	if _, err := io.ReadFull(s, payload); err != nil {
		t.Fatalf("read ClientHello payload: %v", err)
	}
	_ = s.Close()
	return append(hdr[:], payload...)
}

func TestTCP443SplitsClientHelloAndRelays(t *testing.T) {
	tun := newPairedTUN(t)
	defer tun.close()

	origHello := captureRawClientHello(t, "api.nrd.nie.163.com")
	origSize := int(binary.BigEndian.Uint16(origHello[3:5]))

	var receivedMu sync.Mutex
	var received []byte
	upstreamDone := make(chan struct{})

	eng := NewEngine(Options{
		DisableSplitDelay: true,
		DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "115.236.121.88:443" {
				return nil, errors.New("unexpected dial addr: " + addr)
			}
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				defer close(upstreamDone)
				// Expect split ClientHello: 5 + origSize + 5 bytes, then "PING"
				expected := make([]byte, len(origHello)+5)
				if _, err := io.ReadFull(b, expected); err != nil {
					return
				}
				ping := make([]byte, 4)
				if _, err := io.ReadFull(b, ping); err != nil {
					return
				}
				receivedMu.Lock()
				received = append(expected, ping...)
				receivedMu.Unlock()
				_, _ = b.Write([]byte("PONG"))
			}()
			return a, nil
		},
	})
	if err := eng.StartWithEndpoint(tun.engineEP, nil); err != nil {
		t.Fatalf("StartWithEndpoint: %v", err)
	}
	defer eng.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, tun.clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{115, 236, 121, 88}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialContextTCP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := conn.Write(append(append([]byte(nil), origHello...), []byte("PING")...)); err != nil {
		t.Fatalf("write client hello + PING: %v", err)
	}
	pong := make([]byte, 4)
	if _, err := io.ReadFull(conn, pong); err != nil {
		t.Fatalf("read PONG: %v", err)
	}
	if string(pong) != "PONG" {
		t.Fatalf("expected PONG, got %q", string(pong))
	}
	_ = conn.Close()
	<-upstreamDone

	receivedMu.Lock()
	got := append([]byte(nil), received...)
	receivedMu.Unlock()

	if len(got) != len(origHello)+5+4 {
		t.Fatalf("unexpected received length: got %d want %d", len(got), len(origHello)+5+4)
	}
	if got[0] != 0x16 || binary.BigEndian.Uint16(got[3:5]) != 1 {
		t.Fatalf("first TLS record not split to 1 byte: hdr=%x", got[:5])
	}
	if got[6] != 0x16 || int(binary.BigEndian.Uint16(got[9:11])) != origSize-1 {
		t.Fatalf("second TLS record header invalid: hdr=%x", got[6:11])
	}
	reassembled := append([]byte{got[5]}, got[11:11+origSize-1]...)
	if !bytes.Equal(reassembled, origHello[5:]) {
		t.Fatal("reassembled TLS ClientHello payload differs from original")
	}
	if !bytes.Contains(reassembled, []byte("api.nrd.nie.163.com")) {
		t.Fatal("SNI missing from reassembled ClientHello")
	}
}

func TestTCP443FailoverUsesFallbackDNSForDeadIP(t *testing.T) {
	fallbackDNS := startMockTCPDNSServer(t, map[string][]netip.Addr{
		"api.nrd.nie.163.com": {netip.MustParseAddr("115.236.121.2")},
	})

	tun := newPairedTUN(t)
	defer tun.close()

	var dialedFallback atomic.Bool
	origHello := captureRawClientHello(t, "api.nrd.nie.163.com")

	eng := NewEngine(Options{
		DNSServers:        []string{fallbackDNS},
		DisableSplitDelay: true,
		DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == fallbackDNS {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
			}
			if addr == "115.236.121.1:443" {
				return nil, errors.New("simulated dead primary IP")
			}
			if addr == "115.236.121.2:443" {
				dialedFallback.Store(true)
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					buf := make([]byte, len(origHello)+5)
					if _, err := io.ReadFull(b, buf); err != nil {
						return
					}
					_, _ = b.Write([]byte("OK"))
				}()
				return a, nil
			}
			return nil, errors.New("unexpected addr: " + addr)
		},
	})
	// Seed IP -> host mapping as if previous DNS returned 115.236.121.1.
	eng.cacheHostIPs("api.nrd.nie.163.com", []string{"115.236.121.1"}, 60)

	if err := eng.StartWithEndpoint(tun.engineEP, nil); err != nil {
		t.Fatalf("StartWithEndpoint: %v", err)
	}
	defer eng.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, tun.clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{115, 236, 121, 1}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialContextTCP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := conn.Write(origHello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read failover reply: %v", err)
	}
	if string(reply) != "OK" || !dialedFallback.Load() {
		t.Fatalf("expected failover to 115.236.121.2, got reply=%q dialedFallback=%v", string(reply), dialedFallback.Load())
	}
}

func TestSecurityRejectsLoopbackBenchmarkAndIPv6WithoutUpstreamDial(t *testing.T) {
	tun := newPairedTUN(t)
	defer tun.close()

	var upstreamDials atomic.Int32
	eng := NewEngine(Options{
		DisableSplitDelay: true,
		DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
			upstreamDials.Add(1)
			return nil, errors.New("should never dial disallowed target")
		},
	})
	if err := eng.StartWithEndpoint(tun.engineEP, nil); err != nil {
		t.Fatalf("StartWithEndpoint: %v", err)
	}
	defer eng.Stop()

	cases := []struct {
		name  string
		addr  tcpip.FullAddress
		proto tcpip.NetworkProtocolNumber
	}{
		{
			name:  "loopback",
			addr:  tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), Port: 443},
			proto: ipv4.ProtocolNumber,
		},
		{
			name:  "tun-benchmark-ip",
			addr:  tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 1}), Port: 443},
			proto: ipv4.ProtocolNumber,
		},
		{
			name:  "ipv6",
			addr:  tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88}), Port: 443},
			proto: ipv6.ProtocolNumber,
		},
	}

	for _, tc := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := gonet.DialContextTCP(ctx, tun.clientStack, tc.addr, tc.proto)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected %s dial to be refused, but succeeded", tc.name)
		}
	}
	if upstreamDials.Load() != 0 {
		t.Fatalf("expected 0 upstream dials for disallowed targets, got %d", upstreamDials.Load())
	}
}

func TestUDPP2PRelayThroughTUN(t *testing.T) {
	var targetIP netip.Addr
	if ifaces, ierr := net.InterfaceAddrs(); ierr == nil {
		for _, a := range ifaces {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil {
					addr := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
					if core.IsP2PAllowedIP(addr) {
						targetIP = addr
						break
					}
				}
			}
		}
	}
	if !targetIP.IsValid() {
		t.Skip("no non-loopback IPv4 interface available in test environment")
	}

	lanEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(targetIP.AsSlice()), Port: 0})
	if err != nil {
		t.Skipf("cannot bind local IPv4 %s: %v", targetIP, err)
	}
	defer lanEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, rerr := lanEcho.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = lanEcho.WriteToUDP(append([]byte("P2P:"), buf[:n]...), src)
		}
	}()
	lanPort := uint16(lanEcho.LocalAddr().(*net.UDPAddr).Port)

	tun := newPairedTUN(t)
	defer tun.close()

	eng := NewEngine(Options{})
	if err := eng.StartWithEndpoint(tun.engineEP, nil); err != nil {
		t.Fatalf("StartWithEndpoint: %v", err)
	}
	defer eng.Stop()

	dst := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(targetIP.As4()),
		Port: lanPort,
	}
	uconn, err := gonet.DialUDP(tun.clientStack, nil, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP P2P: %v", err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := uconn.Write([]byte("HELLO-UU")); err != nil {
		t.Fatalf("write UDP P2P: %v", err)
	}
	buf := make([]byte, 128)
	n, err := uconn.Read(buf)
	if err != nil {
		t.Fatalf("read UDP P2P reply: %v", err)
	}
	if string(buf[:n]) != "P2P:HELLO-UU" {
		t.Fatalf("unexpected UDP P2P reply: %q", string(buf[:n]))
	}
}

func TestTCPDNSAndConcurrentStopSafety(t *testing.T) {
	dnsAddr := startMockTCPDNSServer(t, map[string][]netip.Addr{
		"api.nrd.nie.163.com": {netip.MustParseAddr("115.236.121.99")},
	})

	tun := newPairedTUN(t)
	defer tun.close()

	var statsCalls atomic.Int32
	eng := NewEngine(Options{
		DNSServers:        []string{dnsAddr},
		DisableSplitDelay: true,
		DialFunc:          (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		OnStats: func(Stats) {
			statsCalls.Add(1)
		},
	})
	if err := eng.StartWithEndpoint(tun.engineEP, nil); err != nil {
		t.Fatalf("StartWithEndpoint: %v", err)
	}

	// Verify TCP :53 DNS interception works over TUN.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, err := gonet.DialContextTCP(ctx, tun.clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	cancel()
	if err != nil {
		t.Fatalf("DialContextTCP DNS: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	q, _ := core.BuildDNSQuery(0x7788, "api.nrd.nie.163.com")
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write TCP DNS query: %v", err)
	}
	var lbuf [2]byte
	if _, err := io.ReadFull(conn, lbuf[:]); err != nil {
		t.Fatalf("read TCP DNS len: %v", err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read TCP DNS reply: %v", err)
	}
	_ = conn.Close()
	ips, _, err := core.ParseDNSResponse(reply, 0x7788)
	if err != nil || len(ips) != 1 || ips[0] != "115.236.121.99" {
		t.Fatalf("unexpected TCP DNS reply: ips=%v err=%v", ips, err)
	}

	// Open an idle TCP:53 connection and immediately Stop() to verify Stop returns promptly without WaitGroup race.
	idleCtx, idleCancel := context.WithTimeout(context.Background(), 2*time.Second)
	idleConn, _ := gonet.DialContextTCP(idleCtx, tun.clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	idleCancel()
	if idleConn != nil {
		defer idleConn.Close()
	}

	stopStart := time.Now()
	if err := eng.Stop(); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}
	if time.Since(stopStart) > 2*time.Second {
		t.Fatalf("Engine.Stop hung for %v with idle DNS connection", time.Since(stopStart))
	}
	if statsCalls.Load() < 2 {
		t.Fatalf("expected OnStats callback on start and stop, got %d", statsCalls.Load())
	}
}
