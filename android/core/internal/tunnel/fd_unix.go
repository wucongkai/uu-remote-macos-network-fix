//go:build unix

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

func makeProtectedControl(protect func(fd int) bool) func(network, address string, c syscall.RawConn) error {
	if protect == nil {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var protectErr error
		if err := c.Control(func(fd uintptr) {
			if !protect(int(fd)) {
				protectErr = errors.New("VpnService.protect failed")
			}
		}); err != nil {
			return err
		}
		return protectErr
	}
}

func makeProtectedDialer(protect func(fd int) bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 6 * time.Second,
		Control: makeProtectedControl(protect),
	}
	return d.DialContext
}

func makeProtectedUDPListener(protect func(fd int) bool) func(ctx context.Context) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: makeProtectedControl(protect),
	}
	return func(ctx context.Context) (*net.UDPConn, error) {
		pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		if err != nil {
			return nil, err
		}
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return nil, errors.New("unexpected non-UDP packet conn")
		}
		return uc, nil
	}
}

// startTUNPump attaches a non-blocking TUN file descriptor to a gVisor channel.Endpoint.
// Ownership of tunFD transfers to the returned cleanup function, which closes it.
func startTUNPump(tunFD int, mtu uint32, log Logger) (*channel.Endpoint, func(), error) {
	if tunFD < 0 {
		return nil, nil, fmt.Errorf("invalid TUN fd: %d", tunFD)
	}
	if err := syscall.SetNonblock(tunFD, true); err != nil {
		return nil, nil, fmt.Errorf("set TUN nonblock: %w", err)
	}
	f := os.NewFile(uintptr(tunFD), "uu-tun")
	if f == nil {
		return nil, nil, errors.New("failed to wrap TUN fd")
	}

	ep := channel.New(512, mtu, "")
	ctx, cancel := context.WithCancel(context.Background())

	// TUN -> gVisor stack
	var pumpWg sync.WaitGroup
	pumpWg.Add(2)
	go func() {
		defer pumpWg.Done()
		bufSize := int(mtu) + 64
		if bufSize < 2048 {
			bufSize = 2048
		}
		buf := make([]byte, bufSize)
		for {
			n, err := f.Read(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
					return
				}
				log.Warn("TUN 读取异常: %v", err)
				return
			}
			if n < 1 {
				continue
			}
			var proto tcpip.NetworkProtocolNumber
			switch buf[0] >> 4 {
			case 4:
				proto = ipv4.ProtocolNumber
			case 6:
				proto = ipv6.ProtocolNumber
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(buf[:n]),
			})
			ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()

	// gVisor stack -> TUN
	go func() {
		defer pumpWg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := v.AsSlice()
			if len(raw) > 0 && (raw[0]>>4 == header.IPv4Version || raw[0]>>4 == header.IPv6Version) {
				if _, err := f.Write(raw); err != nil {
					v.Release()
					pkt.DecRef()
					if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
						return
					}
					log.Warn("TUN 写入异常: %v", err)
					continue
				}
			}
			v.Release()
			pkt.DecRef()
		}
	}()

	cleanup := func() {
		cancel()
		_ = f.Close()
		ep.Close()
		pumpWg.Wait()
	}
	return ep, cleanup, nil
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}
