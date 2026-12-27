//go:build !linux

package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"awg-lite/internal/pkt"
)

var errNotLinux = errors.New("поддерживается только Linux")

// CreateKernelTun is only available on Linux.
func CreateKernelTun(name string, mtu int, addrs []netip.Prefix) (tun.Device, error) {
	return nil, errNotLinux
}

// PingVia is only available on Linux.
func PingVia(ctx context.Context, ifname string, src, dst netip.Addr, count int, interval, timeout time.Duration) (pkt.PingResult, error) {
	return pkt.PingResult{}, errNotLinux
}

// SetAddrs is only available on Linux.
func SetAddrs(name string, addrs []netip.Prefix) error { return errNotLinux }

func setMark(c *net.UDPConn, mark uint32) error { return nil }

func markControl(uint32) func(network, address string, c syscall.RawConn) error { return nil }

// DefaultRoute is only available on Linux.
func DefaultRoute() (string, error) { return "", errNotLinux }
