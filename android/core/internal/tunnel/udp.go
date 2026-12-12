package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"

	"github.com/wucongkai/uu-remote-macos-network-fix/core"
)

const (
	udpNATIdleTimeout = 180 * time.Second
	udpNATPollWindow  = 30 * time.Second
)

type udpNATSession struct {
	engine     *Engine
	clientIP   tcpip.Address
	clientPort uint16
	remoteConn *net.UDPConn
	lastActive atomic.Int64
	closeOnce  sync.Once
	closed     chan struct{}
	flowsMu    sync.Mutex
	flows      map[netip.AddrPort]*gonet.UDPConn
}

func (e *Engine) handleUDPForward(r *udp.ForwarderRequest, stopCh <-chan struct{}) bool {
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	dstPort := int(id.LocalPort)

	// Reject IPv6 UDP immediately.
	if !ok || !dstIP.Is4() {
		return false
	}

	// DNS UDP :53 interception.
	if dstPort == 53 {
		if !e.addWorker() {
			return false
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			e.wg.Done()
			return false
		}
		conn := gonet.NewUDPConn(&wq, ep)
		go func() {
			defer e.wg.Done()
			e.handleUDPDNSConn(conn, stopCh)
		}()
		return true
	}

	// Security boundary for P2P/media UDP traffic.
	if !core.IsP2PAllowedIP(dstIP) {
		return false
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	clientConn := gonet.NewUDPConn(&wq, ep)
	dstAddrPort := netip.AddrPortFrom(dstIP, id.LocalPort)

	sess, natErr := e.getOrCreateUDPNAT(id.RemoteAddress, id.RemotePort, stopCh)
	if natErr != nil {
		_ = clientConn.Close()
		e.log.Warn("创建 UDP NAT 失败: %v", natErr)
		return true
	}
	sess.attachFlow(dstAddrPort, clientConn, stopCh)
	return true
}

func (e *Engine) handleUDPDNSConn(conn *gonet.UDPConn, stopCh <-chan struct{}) {
	defer conn.Close()
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	done := make(chan struct{})
	defer close(done)
	defer cancel()
	go func() {
		select {
		case <-stopCh:
			cancel()
			_ = conn.Close()
		case <-done:
		}
	}()

	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return
	}

	reply, err := e.handleDNSQuery(ctx, buf[:n])
	if err != nil || len(reply) == 0 {
		return
	}
	_, _ = conn.Write(reply)
}

func (e *Engine) getOrCreateUDPNAT(clientIP tcpip.Address, clientPort uint16, stopCh <-chan struct{}) (*udpNATSession, error) {
	select {
	case <-stopCh:
		return nil, net.ErrClosed
	default:
	}

	e.udpMu.Lock()
	if existing, ok := e.udpNAT[clientPort]; ok {
		e.udpMu.Unlock()
		return existing, nil
	}
	e.udpMu.Unlock()

	remoteConn, err := e.listenUDPFunc(context.Background())
	if err != nil {
		return nil, err
	}

	sess := &udpNATSession{
		engine:     e,
		clientIP:   clientIP,
		clientPort: clientPort,
		remoteConn: remoteConn,
		closed:     make(chan struct{}),
		flows:      make(map[netip.AddrPort]*gonet.UDPConn),
	}
	sess.lastActive.Store(time.Now().UnixNano())

	e.udpMu.Lock()
	select {
	case <-stopCh:
		e.udpMu.Unlock()
		_ = remoteConn.Close()
		return nil, net.ErrClosed
	default:
	}
	if existing, ok := e.udpNAT[clientPort]; ok {
		e.udpMu.Unlock()
		_ = remoteConn.Close()
		return existing, nil
	}
	if !e.addWorker() {
		e.udpMu.Unlock()
		_ = remoteConn.Close()
		return nil, net.ErrClosed
	}
	e.udpNAT[clientPort] = sess
	e.udpMu.Unlock()

	go func() {
		defer e.wg.Done()
		sess.readRemoteLoop(stopCh)
	}()
	return sess, nil
}

func (s *udpNATSession) attachFlow(dst netip.AddrPort, flowConn *gonet.UDPConn, stopCh <-chan struct{}) {
	if !s.engine.addWorker() {
		_ = flowConn.Close()
		return
	}

	s.flowsMu.Lock()
	select {
	case <-s.closed:
		s.flowsMu.Unlock()
		s.engine.wg.Done()
		_ = flowConn.Close()
		return
	default:
	}
	if old, ok := s.flows[dst]; ok {
		_ = old.Close()
	}
	s.flows[dst] = flowConn
	s.flowsMu.Unlock()

	dstUDP := &net.UDPAddr{IP: net.IP(dst.Addr().AsSlice()), Port: int(dst.Port())}

	go func() {
		defer s.engine.wg.Done()
		defer func() {
			s.flowsMu.Lock()
			if cur, ok := s.flows[dst]; ok && cur == flowConn {
				delete(s.flows, dst)
			}
			s.flowsMu.Unlock()
			_ = flowConn.Close()
		}()

		buf := make([]byte, 65535)
		for {
			select {
			case <-stopCh:
				return
			case <-s.closed:
				return
			default:
			}
			_ = flowConn.SetReadDeadline(time.Now().Add(udpNATPollWindow))
			n, err := flowConn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if time.Since(time.Unix(0, s.lastActive.Load())) >= udpNATIdleTimeout {
						return
					}
					continue
				}
				return
			}
			s.lastActive.Store(time.Now().UnixNano())
			if _, werr := s.remoteConn.WriteToUDP(buf[:n], dstUDP); werr != nil {
				if errors.Is(werr, net.ErrClosed) {
					return
				}
			}
		}
	}()
}

func (s *udpNATSession) readRemoteLoop(stopCh <-chan struct{}) {
	defer s.close()
	buf := make([]byte, 65535)
	for {
		select {
		case <-stopCh:
			return
		case <-s.closed:
			return
		default:
		}
		_ = s.remoteConn.SetReadDeadline(time.Now().Add(udpNATPollWindow))
		n, src, err := s.remoteConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Since(time.Unix(0, s.lastActive.Load())) >= udpNATIdleTimeout {
					return
				}
				continue
			}
			continue
		}
		if src == nil {
			continue
		}
		ip4 := src.IP.To4()
		if ip4 == nil {
			continue
		}
		srcIP := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
		if !core.IsP2PAllowedIP(srcIP) {
			continue
		}
		s.lastActive.Store(time.Now().UnixNano())
		srcAddrPort := netip.AddrPortFrom(srcIP, uint16(src.Port))

		// Fast path: write back through the cached gonet.UDPConn for this peer.
		s.flowsMu.Lock()
		flowConn := s.flows[srcAddrPort]
		s.flowsMu.Unlock()
		if flowConn != nil {
			_, _ = flowConn.Write(buf[:n])
			continue
		}

		// Full-Cone P2P path: reply came from a new peer IP:port; dial once and cache in s.flows.
		s.engine.mu.Lock()
		stk := s.engine.stk
		s.engine.mu.Unlock()
		if stk == nil {
			return
		}
		localAddr := &tcpip.FullAddress{
			NIC:  defaultNICID,
			Addr: tcpip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}),
			Port: uint16(src.Port),
		}
		remoteAddr := &tcpip.FullAddress{
			NIC:  defaultNICID,
			Addr: s.clientIP,
			Port: s.clientPort,
		}
		if peerConn, derr := gonet.DialUDP(stk, localAddr, remoteAddr, ipv4.ProtocolNumber); derr == nil {
			_, _ = peerConn.Write(buf[:n])
			s.flowsMu.Lock()
			select {
			case <-s.closed:
				s.flowsMu.Unlock()
				_ = peerConn.Close()
				return
			default:
				if _, exists := s.flows[srcAddrPort]; !exists && len(s.flows) < 256 {
					s.flows[srcAddrPort] = peerConn
					s.flowsMu.Unlock()
				} else {
					s.flowsMu.Unlock()
					_ = peerConn.Close()
				}
			}
		}
	}
}

func (s *udpNATSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.remoteConn.Close()
		s.flowsMu.Lock()
		for k, fc := range s.flows {
			_ = fc.Close()
			delete(s.flows, k)
		}
		s.flowsMu.Unlock()

		s.engine.udpMu.Lock()
		if cur, ok := s.engine.udpNAT[s.clientPort]; ok && cur == s {
			delete(s.engine.udpNAT, s.clientPort)
		}
		s.engine.udpMu.Unlock()
	})
}

func (e *Engine) closeAllUDPNAT() {
	e.udpMu.Lock()
	sessions := make([]*udpNATSession, 0, len(e.udpNAT))
	for _, sess := range e.udpNAT {
		sessions = append(sessions, sess)
	}
	e.udpMu.Unlock()
	for _, sess := range sessions {
		sess.close()
	}
}
