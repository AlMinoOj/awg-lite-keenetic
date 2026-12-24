package engine

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// LiteBind is a minimal IPv4-only UDP bind with batch size 1. amneziawg-go
// sizes all of its per-device buffer pools by the bind batch size; the default
// bind uses 128 on Linux, which costs ~20-30 MB per device. Scanner devices
// only exchange a handful of packets, so they use this bind instead.
type LiteBind struct {
	mu   sync.Mutex
	c    *net.UDPConn
	mark uint32
}

func NewLiteBind() *LiteBind { return &LiteBind{} }

type liteEndpoint netip.AddrPort

func (e liteEndpoint) ClearSrc()           {}
func (e liteEndpoint) SrcToString() string { return "" }
func (e liteEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e liteEndpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
func (e liteEndpoint) DstIP() netip.Addr { return netip.AddrPort(e).Addr() }
func (e liteEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

func (b *LiteBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	if b.mark != 0 {
		if err := setMark(c, b.mark); err != nil {
			c.Close()
			return nil, 0, err
		}
	}
	b.c = c
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = liteEndpoint(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *LiteBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	err := b.c.Close()
	b.c = nil
	return err
}

func (b *LiteBind) SetMark(mark uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mark = mark
	if b.c != nil {
		return setMark(b.c, mark)
	}
	return nil
}

func (b *LiteBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	e, ok := ep.(liteEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, netip.AddrPort(e)); err != nil {
			return err
		}
	}
	return nil
}

func (b *LiteBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	if !ap.Addr().Unmap().Is4() {
		return nil, errors.New("поддерживается только IPv4")
	}
	return liteEndpoint(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())), nil
}

func (b *LiteBind) BatchSize() int { return 1 }
