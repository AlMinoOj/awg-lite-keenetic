package health

import (
	"context"
	"net/netip"
	"time"

	"awg-lite/internal/engine"
	"awg-lite/internal/pkt"
)

const (
	pingInterval = 200 * time.Millisecond
	pingTimeout  = 1500 * time.Millisecond
	// some DPI lets a new flow run for a few seconds and then cuts it
	defaultHold = 8 * time.Second
)

// defaultTarget is pinged when the configured name cannot be resolved.
var defaultTarget = netip.AddrFrom4([4]byte{1, 1, 1, 1})

// Path is what to ping and through which interface.
type Path struct {
	Iface  string
	Src    netip.Addr
	Target string // IPv4 address or domain
	Count  int
}

// Prober measures tunnels. Tests replace its two network functions.
type Prober struct {
	Ping   func(ctx context.Context, iface string, src, dst netip.Addr, count int, interval, timeout time.Duration) (pkt.PingResult, error)
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	Hold   time.Duration // see Works
}

// NewProber returns a Prober that uses the real network.
func NewProber() Prober {
	return Prober{Ping: engine.PingVia, Lookup: engine.LookupIPv4, Hold: defaultHold}
}

// Target turns the configured ping target into an address. It always returns
// a usable IPv4 one.
func (p Prober) Target(ctx context.Context, target string) netip.Addr {
	if ips, err := p.Lookup(ctx, target); err == nil {
		for _, ip := range ips {
			if ip = ip.Unmap(); ip.Is4() {
				return ip
			}
		}
	}
	return defaultTarget
}

// Measure pings through the tunnel. The handshake fields are the caller's.
func (p Prober) Measure(ctx context.Context, path Path) Measurement {
	return p.measure(ctx, path, p.Target(ctx, path.Target))
}

func (p Prober) measure(ctx context.Context, path Path, dst netip.Addr) Measurement {
	r, err := p.Ping(ctx, path.Iface, path.Src, dst, path.Count, pingInterval, pingTimeout)
	m := Measurement{At: time.Now(), Err: err, Loss: 1}
	if err == nil {
		m.Loss = r.Loss()
		m.RTT = float64(r.AvgRTT().Microseconds()) / 1000
	}
	return m
}

// Works checks a connection that has just been replaced: it must pass traffic
// within the limits and still do so a few seconds later.
func (p Prober) Works(ctx context.Context, path Path, l Limits) bool {
	dst := p.Target(ctx, path.Target)
	if len(l.pathProblems(p.measure(ctx, path, dst))) > 0 {
		return false
	}
	select {
	case <-time.After(p.Hold):
	case <-ctx.Done():
		return false
	}
	path.Count = 3
	return p.measure(ctx, path, dst).Loss < 1
}
