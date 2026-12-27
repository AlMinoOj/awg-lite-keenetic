// Package memtun is an in-process tun.Device used to probe WARP endpoints
// without creating kernel interfaces: we inject ICMP echo requests and read the
// replies that the AmneziaWG device decrypts.
package memtun

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"awg-lite/internal/pkt"
)

// Tun implements tun.Device.
type Tun struct {
	mtu    int
	in     chan []byte
	events chan tun.Event
	closed chan struct{}
	once   sync.Once

	mu      sync.Mutex
	waiters map[uint32]chan struct{}
}

var _ tun.Device = (*Tun)(nil)

// New creates a memory TUN.
func New(mtu int) *Tun {
	t := &Tun{
		mtu:     mtu,
		in:      make(chan []byte, 64),
		events:  make(chan tun.Event, 2),
		closed:  make(chan struct{}),
		waiters: map[uint32]chan struct{}{},
	}
	t.events <- tun.EventUp
	return t
}

func (t *Tun) File() *os.File           { return nil }
func (t *Tun) MTU() (int, error)        { return t.mtu, nil }
func (t *Tun) Name() (string, error)    { return "memtun", nil }
func (t *Tun) Events() <-chan tun.Event { return t.events }
func (t *Tun) BatchSize() int           { return 1 }

func (t *Tun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *Tun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *Tun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if _, id, seq, ok := pkt.ParseEchoReply(b[offset:], true); ok {
			key := uint32(id)<<16 | uint32(seq)
			t.mu.Lock()
			if ch, ok := t.waiters[key]; ok {
				close(ch)
				delete(t.waiters, key)
			}
			t.mu.Unlock()
		}
	}
	return len(bufs), nil
}

// Ping sends count echo requests through the tunnel from src to dst.
func (t *Tun) Ping(ctx context.Context, src, dst netip.Addr, count int, interval, timeout time.Duration) pkt.PingResult {
	id := uint16(rand.IntN(0xffff) + 1)
	var res pkt.PingResult
	if src, dst = src.Unmap(), dst.Unmap(); !src.Is4() || !dst.Is4() {
		return res
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		if i > 0 {
			select {
			case <-time.After(interval):
			case <-ctx.Done():
				wg.Wait()
				return res
			}
		}
		seq := uint16(i + 1)
		ch := make(chan struct{})
		key := uint32(id)<<16 | uint32(seq)
		t.mu.Lock()
		t.waiters[key] = ch
		t.mu.Unlock()
		p := pkt.IPv4ICMPEcho(src, dst, id, seq, []byte("awg-lite-probe-00000000000000000000"))
		start := time.Now()
		select {
		case t.in <- p:
		case <-t.closed:
			wg.Wait()
			return res
		}
		mu.Lock()
		res.Sent++
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ch:
				mu.Lock()
				res.Recv++
				res.RTTs = append(res.RTTs, time.Since(start))
				mu.Unlock()
			case <-time.After(timeout):
			case <-ctx.Done():
			case <-t.closed:
			}
			t.mu.Lock()
			delete(t.waiters, key)
			t.mu.Unlock()
		}()
	}
	wg.Wait()
	return res
}
