//go:build !unix

package tunnel

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
)

func makeProtectedDialer(_ func(fd int) bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 6 * time.Second}
	return d.DialContext
}

func makeProtectedUDPListener(_ func(fd int) bool) func(ctx context.Context) (*net.UDPConn, error) {
	return func(ctx context.Context) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	}
}

func startTUNPump(_ int, _ uint32, _ Logger) (*channel.Endpoint, func(), error) {
	return nil, nil, errors.New("TUN file descriptor is only supported on Unix/Android")
}

func closeFD(_ int) {}
