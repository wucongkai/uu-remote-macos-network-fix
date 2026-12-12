package tunnel

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"

	"github.com/wucongkai/uu-remote-macos-network-fix/core"
)

func (e *Engine) handleTCPForward(r *tcp.ForwarderRequest, stopCh <-chan struct{}) {
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	dstPort := int(id.LocalPort)

	// Reject IPv6 immediately with TCP RST so Happy Eyeballs falls back to IPv4.
	if !ok || !dstIP.Is4() {
		r.Complete(true)
		return
	}

	// Accept DNS-over-TCP to our virtual DNS IP (198.18.0.2:53) or any :53 target.
	if dstPort == 53 {
		if !e.addWorker() {
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			e.wg.Done()
			r.Complete(true)
			return
		}
		r.Complete(false)
		conn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer e.wg.Done()
			e.handleTCPDNSConn(conn, stopCh)
		}()
		return
	}

	// Enforce security boundary: reject loopback, link-local, benchmark (TUN range), multicast, broadcast.
	if !core.IsP2PAllowedIP(dstIP) {
		e.log.Warn("拒绝非法 TCP 目标 %s:%d", dstIP.String(), dstPort)
		r.Complete(true)
		return
	}

	if !e.addWorker() {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		e.wg.Done()
		r.Complete(true)
		return
	}
	r.Complete(false)

	clientConn := gonet.NewTCPConn(&wq, ep)
	go func() {
		defer e.wg.Done()
		e.serveTCPConn(clientConn, dstIP, dstPort, stopCh)
	}()
}

func (e *Engine) handleTCPDNSConn(conn net.Conn, stopCh <-chan struct{}) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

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

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen < 12 || qLen > 4096 {
		return
	}
	query := make([]byte, qLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}

	reply, err := e.handleDNSQuery(ctx, query)
	if err != nil || len(reply) == 0 {
		return
	}
	frame := make([]byte, 2+len(reply))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
	copy(frame[2:], reply)
	_, _ = conn.Write(frame)
}

func (e *Engine) serveTCPConn(clientConn net.Conn, dstIP netip.Addr, dstPort int, stopCh <-chan struct{}) {
	defer clientConn.Close()

	e.activeConns.Add(1)
	e.totalConns.Add(1)
	e.notifyStats()
	defer func() {
		e.activeConns.Add(-1)
		e.notifyStats()
	}()

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 12*time.Second)
	dialDone := make(chan struct{})
	go func() {
		select {
		case <-stopCh:
			dialCancel()
			_ = clientConn.Close()
		case <-dialDone:
		}
	}()

	upstream, chosenIP, mappedHost, err := e.dialTCPUpstream(dialCtx, dstIP, dstPort)
	close(dialDone)
	dialCancel()
	if err != nil {
		if mappedHost != "" {
			e.log.Warn("TCP 上游连接失败 host=%s ip=%s port=%d err=%v", mappedHost, dstIP, dstPort, err)
		} else {
			e.log.Warn("TCP 上游连接失败 ip=%s port=%d err=%v", dstIP, dstPort, err)
		}
		return
	}
	defer upstream.Close()

	relayDone := make(chan struct{})
	defer close(relayDone)
	go func() {
		select {
		case <-stopCh:
			_ = clientConn.Close()
			_ = upstream.Close()
		case <-relayDone:
		}
	}()

	reader := bufio.NewReader(clientConn)

	// Apply 1+(N-1) byte TLS ClientHello record split on public IPv4 port 443.
	// Handshake transcript, SNI, certificates, and end-to-end TLS verification are untouched.
	if dstPort == 443 && core.IsGlobalIP(dstIP) {
		if err := core.ForwardInitial(reader, clientConn, upstream, e.splitDelay); err != nil {
			e.log.Warn("TLS 初始握手拆包转发失败 ip=%s err=%v", chosenIP, err)
			return
		}
		if mappedHost != "" {
			e.log.Info("TLS 隧道已建立 host=%s ip=%s:443", mappedHost, chosenIP)
		} else {
			e.log.Info("TLS 隧道已建立 ip=%s:443", chosenIP)
		}
	}

	core.Relay(reader, clientConn, upstream)
}

func (e *Engine) dialTCPUpstream(ctx context.Context, dstIP netip.Addr, dstPort int) (net.Conn, string, string, error) {
	ipStr := dstIP.String()
	mappedHost, hasHost := e.lookupHostForIP(ipStr)

	// Fast path: dial target IP directly unless it's already in bad-IP cooldown and we know its domain.
	if !(dstPort == 443 && hasHost && e.isBadIP(ipStr)) {
		conn, err := e.dialAttempt(ctx, ipStr, dstPort)
		if err == nil {
			e.clearBadIP(ipStr)
			return conn, ipStr, mappedHost, nil
		}
		if dstPort != 443 || !hasHost {
			return nil, "", mappedHost, err
		}
		e.markBadIP(ipStr)
	}

	// Failover for port 443 of an allowed UU domain: try alternative public IPv4s from fallback TCP DNS.
	e.log.Info("节点不可达，按域名回退重试 host=%s failed_ip=%s", mappedHost, ipStr)
	altIPs, err := e.resolveFallbackIPs(ctx, mappedHost)
	if err != nil {
		// Last attempt on original IP if fallback DNS failed.
		conn, derr := e.dialAttempt(ctx, ipStr, dstPort)
		if derr == nil {
			e.clearBadIP(ipStr)
			return conn, ipStr, mappedHost, nil
		}
		return nil, "", mappedHost, derr
	}

	var lastErr error
	for _, alt := range altIPs {
		if alt == ipStr {
			continue
		}
		conn, derr := e.dialAttempt(ctx, alt, dstPort)
		if derr == nil {
			e.clearBadIP(alt)
			return conn, alt, mappedHost, nil
		}
		e.markBadIP(alt)
		lastErr = derr
	}
	if lastErr != nil {
		return nil, "", mappedHost, lastErr
	}
	conn, derr := e.dialAttempt(ctx, ipStr, dstPort)
	return conn, ipStr, mappedHost, derr
}

func (e *Engine) dialAttempt(ctx context.Context, ip string, port int) (net.Conn, error) {
	dCtx := ctx
	var cancel context.CancelFunc
	if e.attemptTime > 0 {
		dCtx, cancel = context.WithTimeout(ctx, e.attemptTime)
		defer cancel()
	}
	return e.dialFunc(dCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}
