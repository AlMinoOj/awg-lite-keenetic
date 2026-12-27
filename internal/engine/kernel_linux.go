//go:build linux

package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"

	"awg-lite/internal/pkt"
)

// CreateKernelTun creates a kernel TUN interface, assigns IPv4 addresses and
// brings it up. No routes or rules are touched.
func CreateKernelTun(name string, mtu int, addrs []netip.Prefix) (tun.Device, error) {
	t, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("создание TUN %s: %w", name, err)
	}
	if err := configureLink(name, addrs); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func configureLink(name string, addrs []netip.Prefix) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	var v4 []netip.Prefix
	for _, p := range addrs {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		}
	}
	if len(v4) > 0 {
		p := v4[0]
		ifr, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		a := p.Addr().As4()
		if err := ifr.SetInet4Addr(a[:]); err != nil {
			return err
		}
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFADDR, ifr); err != nil {
			return fmt.Errorf("адрес %s на %s: %w", p, name, err)
		}
		mask := prefixMask(p.Bits())
		ifr, _ = unix.NewIfreq(name)
		if err := ifr.SetInet4Addr(mask[:]); err != nil {
			return err
		}
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, ifr); err != nil {
			return fmt.Errorf("маска %s на %s: %w", p, name, err)
		}
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("флаги %s: %w", name, err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("поднятие %s: %w", name, err)
	}
	return nil
}

func prefixMask(bits int) [4]byte {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return [4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}
}

// PingVia sends ICMP echo requests bound to the interface (SO_BINDTODEVICE),
// so they leave through the tunnel regardless of the routing table.
func PingVia(ctx context.Context, ifname string, src, dst netip.Addr, count int, interval, timeout time.Duration) (pkt.PingResult, error) {
	var res pkt.PingResult
	if dst = dst.Unmap(); !dst.Is4() {
		return res, fmt.Errorf("ping %s: нужен IPv4-адрес", dst)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return res, fmt.Errorf("raw socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname); err != nil {
		return res, fmt.Errorf("SO_BINDTODEVICE %s: %w", ifname, err)
	}
	if src.IsValid() && src.Is4() {
		_ = unix.Bind(fd, &unix.SockaddrInet4{Addr: src.As4()})
	}
	tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	id := uint16(rand.IntN(0xffff) + 1)
	sent := map[uint16]time.Time{}
	dstSA := &unix.SockaddrInet4{Addr: dst.As4()}
	buf := make([]byte, 1500)
	next := time.Now()
	var seq uint16
	var lastSend time.Time
	for {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		now := time.Now()
		if int(seq) < count && !now.Before(next) {
			seq++
			msg := pkt.ICMPEcho(id, seq, []byte("awg-lite-probe-00000000000000000000"))
			if err := unix.Sendto(fd, msg, 0, dstSA); err == nil {
				sent[seq] = now
				res.Sent++
			} else if errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.ENODEV) {
				return res, fmt.Errorf("отправка через %s: %w", ifname, err)
			} else {
				res.Sent++
			}
			lastSend = now
			next = now.Add(interval)
		}
		if int(seq) >= count && (len(sent) == 0 || time.Since(lastSend) > timeout) {
			return res, nil
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		from, rid, rseq, ok := pkt.ParseEchoReply(buf[:n])
		if !ok || rid != id || from != dst {
			continue
		}
		if t0, ok := sent[rseq]; ok {
			if d := time.Since(t0); d <= timeout {
				res.Recv++
				res.RTTs = append(res.RTTs, d)
			}
			delete(sent, rseq)
		}
	}
}

// SetAddrs re-assigns the IPv4 address of an existing interface.
func SetAddrs(name string, addrs []netip.Prefix) error { return configureLink(name, addrs) }

func setMark(c *net.UDPConn, mark uint32) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	}); err != nil {
		return err
	}
	return serr
}

// markControl sets the fwmark on sockets of a net.Dialer.
func markControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return serr
	}
}

// DefaultRoute returns the interface of the default route, "" if there is none.
func DefaultRoute() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return defaultRoute(f), nil
}
