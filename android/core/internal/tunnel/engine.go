package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"

	"github.com/wucongkai/uu-remote-macos-network-fix/core"
)

const (
	defaultNICID tcpip.NICID = 1
	defaultMTU   uint32      = 1500
)

// Logger is the minimal logging interface used by the Android tunnel engine.
type Logger interface {
	Info(format string, args ...any)
	Warn(format string, args ...any)
	Error(format string, args ...any)
}

type noopLogger struct{}

func (noopLogger) Info(string, ...any)  {}
func (noopLogger) Warn(string, ...any)  {}
func (noopLogger) Error(string, ...any) {}

// Stats contains live runtime counters for the tunnel engine.
type Stats struct {
	Running     bool
	ActiveConns int64
	TotalConns  int64
	DNSQueries  int64
}

// Options configures a tunnel Engine.
type Options struct {
	Logger            Logger
	Protect           func(fd int) bool
	DialFunc          core.DialFunc
	ListenUDPFunc     func(ctx context.Context) (*net.UDPConn, error)
	DNSServers        []string
	SplitDelay        time.Duration
	DisableSplitDelay bool
	OnStats           func(Stats)
}

// Engine runs a userspace gVisor TCP/IP stack over an Android TUN interface,
// intercepting DNS for TCP DNS failover, splitting initial TLS ClientHello
// records on port 443, and transparently relaying other TCP/UDP (P2P) traffic.
type Engine struct {
	log           Logger
	dialFunc      core.DialFunc
	listenUDPFunc func(ctx context.Context) (*net.UDPConn, error)
	dnsServers    []string
	splitDelay    time.Duration
	attemptTime   time.Duration
	badIPTTL      time.Duration
	onStats       func(Stats)

	mu      sync.Mutex
	running bool
	stk     *stack.Stack
	stopCh  chan struct{}
	cleanup func()
	wg      sync.WaitGroup

	dnsMu    sync.Mutex
	dnsCache map[string]dnsCacheEntry
	ipToHost map[string]ipHostEntry
	badIPs   map[string]time.Time

	udpMu  sync.Mutex
	udpNAT map[uint16]*udpNATSession

	activeConns atomic.Int64
	totalConns  atomic.Int64
	dnsQueries  atomic.Int64
}

// NewProtectedDialer creates a TCP dialer that invokes protect on each socket fd.
func NewProtectedDialer(protect func(fd int) bool) core.DialFunc {
	return makeProtectedDialer(protect)
}

// NewEngine creates an Engine with the given options.
func NewEngine(opts Options) *Engine {
	log := opts.Logger
	if log == nil {
		log = noopLogger{}
	}
	dialFn := opts.DialFunc
	if dialFn == nil {
		dialFn = makeProtectedDialer(opts.Protect)
	}
	listenUDP := opts.ListenUDPFunc
	if listenUDP == nil {
		listenUDP = makeProtectedUDPListener(opts.Protect)
	}
	dnsServers := opts.DNSServers
	if len(dnsServers) == 0 {
		dnsServers = append([]string(nil), core.DefaultDNSServers...)
	}
	splitDelay := opts.SplitDelay
	if !opts.DisableSplitDelay && splitDelay == 0 {
		splitDelay = core.DefaultSplitDelay
	}
	return &Engine{
		log:           log,
		dialFunc:      dialFn,
		listenUDPFunc: listenUDP,
		dnsServers:    dnsServers,
		splitDelay:    splitDelay,
		attemptTime:   3 * time.Second,
		badIPTTL:      5 * time.Minute,
		onStats:       opts.OnStats,
		dnsCache:      make(map[string]dnsCacheEntry),
		ipToHost:      make(map[string]ipHostEntry),
		badIPs:        make(map[string]time.Time),
		udpNAT:        make(map[uint16]*udpNATSession),
	}
}

// StartWithFD attaches the engine to a detached Android VpnService TUN file descriptor.
// Engine unconditionally takes sole ownership of tunFD and closes it on error or Stop.
func (e *Engine) StartWithFD(tunFD int, mtu int) error {
	m := uint32(mtu)
	if m < 576 || m > 65535 {
		m = defaultMTU
	}
	ep, cleanup, err := startTUNPump(tunFD, m, e.log)
	if err != nil {
		closeFD(tunFD)
		return err
	}
	if err := e.StartWithEndpoint(ep, cleanup); err != nil {
		cleanup()
		return err
	}
	return nil
}

// addWorker atomically checks e.running and increments e.wg under e.mu so e.wg.Add
// can never race with Stop's e.wg.Wait.
func (e *Engine) addWorker() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return false
	}
	e.wg.Add(1)
	return true
}

// StartWithEndpoint starts the netstack over any gVisor LinkEndpoint (used directly in offline tests).
func (e *Engine) StartWithEndpoint(ep stack.LinkEndpoint, cleanup func()) error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return errors.New("tunnel already running")
	}

	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	// Enable TCP SACK for resilient high-throughput streaming over mobile Wi-Fi.
	sack := tcpip.TCPSACKEnabled(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	if err := stk.CreateNIC(defaultNICID, ep); err != nil {
		stk.Close()
		e.mu.Unlock()
		return fmt.Errorf("create netstack NIC: %v", err)
	}

	// Promiscuous + spoofing allows accepting and replying for arbitrary destination IPs.
	if err := stk.SetPromiscuousMode(defaultNICID, true); err != nil {
		stk.Close()
		e.mu.Unlock()
		return fmt.Errorf("enable promiscuous mode: %v", err)
	}
	if err := stk.SetSpoofing(defaultNICID, true); err != nil {
		stk.Close()
		e.mu.Unlock()
		return fmt.Errorf("enable spoofing: %v", err)
	}

	stk.SetRouteTable([]tcpip.Route{
		{Destination: headerSubnetV4(), NIC: defaultNICID},
		{Destination: headerSubnetV6(), NIC: defaultNICID},
	})

	stopCh := make(chan struct{})
	e.stk = stk
	e.stopCh = stopCh
	e.cleanup = cleanup
	e.running = true

	// Register TCP and UDP forwarders.
	tcpFwd := tcp.NewForwarder(stk, 0, 1024, func(r *tcp.ForwarderRequest) {
		e.handleTCPForward(r, stopCh)
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(stk, func(r *udp.ForwarderRequest) bool {
		return e.handleUDPForward(r, stopCh)
	})
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	e.mu.Unlock()

	e.log.Info("UU 安卓修复引擎已启动（TCP DNS + 首包 TLS 拆包 + UDP P2P）")
	e.notifyStats()
	return nil
}

// Stop shuts down the netstack, tears down active UDP NAT sessions, and closes the TUN fd.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return nil
	}
	stk := e.stk
	stopCh := e.stopCh
	cleanup := e.cleanup
	e.stk = nil
	e.stopCh = nil
	e.cleanup = nil
	e.running = false
	e.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if cleanup != nil {
		cleanup()
	}
	e.closeAllUDPNAT()
	if stk != nil {
		stk.Close()
	}
	e.wg.Wait()
	e.log.Info("UU 安卓修复引擎已停止")
	e.notifyStats()
	return nil
}

// Stats returns a snapshot of current engine metrics.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	running := e.running
	e.mu.Unlock()
	return Stats{
		Running:     running,
		ActiveConns: e.activeConns.Load(),
		TotalConns:  e.totalConns.Load(),
		DNSQueries:  e.dnsQueries.Load(),
	}
}

func (e *Engine) notifyStats() {
	if e.onStats != nil {
		e.onStats(e.Stats())
	}
}

func headerSubnetV4() tcpip.Subnet {
	sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{0, 0, 0, 0}), tcpip.MaskFromBytes([]byte{0, 0, 0, 0}))
	return sub
}

func headerSubnetV6() tcpip.Subnet {
	var zero [16]byte
	sub, _ := tcpip.NewSubnet(tcpip.AddrFrom16(zero), tcpip.MaskFromBytes(zero[:]))
	return sub
}

func tcpipAddrToNetip(addr tcpip.Address) (netip.Addr, bool) {
	b := addr.AsSlice()
	if len(b) == 4 {
		return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}), true
	}
	if len(b) == 16 {
		var a16 [16]byte
		copy(a16[:], b)
		return netip.AddrFrom16(a16), true
	}
	return netip.Addr{}, false
}
