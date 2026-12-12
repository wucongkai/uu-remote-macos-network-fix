package uucore

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/wucongkai/uu-remote-macos-network-fix/android/core/internal/tunnel"
	"github.com/wucongkai/uu-remote-macos-network-fix/core"
)

// CoreVersion identifies the embedded Android Go tunnel core version.
const CoreVersion = "0.1.10"

// Protector protects outbound sockets from looping back into Android's VpnService TUN.
// Uses int32 so gomobile binds directly to Java/Kotlin int (matching VpnService.protect).
type Protector interface {
	Protect(fd int32) bool
}

// EventListener receives structured log messages and live counter updates on Android.
type EventListener interface {
	OnLog(level string, message string)
	OnStats(activeConns int64, totalConns int64, dnsQueries int64)
}

type bridgeLogger struct {
	listener EventListener
}

func (b bridgeLogger) Info(format string, args ...any) {
	if b.listener != nil {
		b.listener.OnLog("INFO", fmt.Sprintf(format, args...))
	}
}

func (b bridgeLogger) Warn(format string, args ...any) {
	if b.listener != nil {
		b.listener.OnLog("WARN", fmt.Sprintf(format, args...))
	}
}

func (b bridgeLogger) Error(format string, args ...any) {
	if b.listener != nil {
		b.listener.OnLog("ERROR", fmt.Sprintf(format, args...))
	}
}

// Tunnel is the gomobile-exported handle controlled by Android's VpnService.
type Tunnel struct {
	mu     sync.Mutex
	engine *tunnel.Engine
}

// NewTunnel creates a new Android TUN engine bound to the given protector and listener.
func NewTunnel(protector Protector, listener EventListener) *Tunnel {
	var protectFn func(int) bool
	if protector != nil {
		protectFn = func(fd int) bool {
			return protector.Protect(int32(fd))
		}
	}
	eng := tunnel.NewEngine(tunnel.Options{
		Logger:  bridgeLogger{listener: listener},
		Protect: protectFn,
		OnStats: func(s tunnel.Stats) {
			if listener != nil {
				listener.OnStats(s.ActiveConns, s.TotalConns, s.DNSQueries)
			}
		},
	})
	return &Tunnel{engine: eng}
}

// Start attaches the Go userspace netstack to the detached Android TUN file descriptor.
func (t *Tunnel) Start(tunFd int32, mtu int32) error {
	t.mu.Lock()
	eng := t.engine
	t.mu.Unlock()
	return eng.StartWithFD(int(tunFd), int(mtu))
}

// Stop stops the netstack and closes the owned TUN file descriptor.
func (t *Tunnel) Stop() error {
	t.mu.Lock()
	eng := t.engine
	t.mu.Unlock()
	return eng.Stop()
}

// IsRunning reports whether the tunnel engine is active.
func (t *Tunnel) IsRunning() bool {
	return t.engine.Stats().Running
}

// ActiveConns returns the number of currently open TCP tunnels.
func (t *Tunnel) ActiveConns() int64 {
	return t.engine.Stats().ActiveConns
}

// TotalConns returns the total number of TCP tunnels handled since creation.
func (t *Tunnel) TotalConns() int64 {
	return t.engine.Stats().TotalConns
}

// DnsQueries returns the total number of intercepted DNS queries.
func (t *Tunnel) DnsQueries() int64 {
	return t.engine.Stats().DNSQueries
}

// ProbeConnectivity tests end-to-end TCP DNS + TLS ClientHello 1+(N-1) splitting +
// certificate verification against https://api.nrd.nie.163.com/ and returns JSON.
func ProbeConnectivity(protector Protector) string {
	var protectFn func(int) bool
	if protector != nil {
		protectFn = func(fd int) bool {
			return protector.Protect(int32(fd))
		}
	}
	dialFn := tunnel.NewProtectedDialer(protectFn)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	res := core.ProbeHTTPS(ctx, dialFn, core.DefaultDNSServers, core.DefaultProbeHost, core.DefaultSplitDelay, "UU-HDU-Android-Probe/1.0")
	raw, err := json.Marshal(res)
	if err != nil {
		return `{"ok":false,"message":"序列化检测结果失败"}`
	}
	return string(raw)
}

// Version returns the Go core version string.
func Version() string {
	return CoreVersion
}
