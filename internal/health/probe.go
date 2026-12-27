package health

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"awg-lite/internal/engine"
	"awg-lite/internal/pkt"
)

const (
	PingInterval = 200 * time.Millisecond
	PingTimeout  = 1500 * time.Millisecond
	// some DPI lets a new flow run for a few seconds and then cuts it
	Hold = 8 * time.Second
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
	Hold   time.Duration // see Limits.Try
}

// NewProber returns a Prober that uses the real network.
func NewProber() Prober {
	return Prober{Ping: engine.PingVia, Lookup: engine.LookupIPv4, Hold: Hold}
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
	return measure(func(n int) (pkt.PingResult, error) {
		return p.Ping(ctx, path.Iface, path.Src, dst, n, PingInterval, PingTimeout)
	}, path.Count)
}

func measure(ping func(count int) (pkt.PingResult, error), count int) Measurement {
	r, err := ping(count)
	m := Measurement{At: time.Now(), Err: err, Loss: 1}
	if err == nil {
		m.Loss = r.Loss()
		m.RTT = float64(r.AvgRTT().Microseconds()) / 1000
	}
	return m
}

// Try checks the connection a tunnel has now, see Trial.
func (p Prober) Try(ctx context.Context, path Path, l Limits) Trial {
	dst := p.Target(ctx, path.Target)
	return l.Try(ctx, p.Hold, path.Count, func(n int) (pkt.PingResult, error) {
		return p.Ping(ctx, path.Iface, path.Src, dst, n, PingInterval, PingTimeout)
	})
}

// Trial is the verdict on a connection that has just been made.
type Trial struct {
	Loss, RTT float64
	// Works: traffic passes and still does a few seconds later.
	Works bool
	// Slow: it works, but the periodic checks will call it bad. Replacing it
	// makes sense only if there is something faster.
	Slow    bool
	Problem string // why it does not work
}

// Good reports whether the periodic checks will be content with it.
func (t Trial) Good() bool { return t.Works && !t.Slow }

// Try decides whether a new connection is any good. It is the one rule for
// scanned endpoints and for running tunnels; they only differ in how they
// ping. The second look after hold is there because some DPI lets a flow run
// for a few seconds and then cuts it.
func (l Limits) Try(ctx context.Context, hold time.Duration, count int, ping func(count int) (pkt.PingResult, error)) Trial {
	began := time.Now()
	m := measure(ping, count)
	t := Trial{Loss: m.Loss, RTT: m.RTT}
	if why := l.broken(m); len(why) > 0 {
		t.Problem = why[0]
		return t
	}
	select {
	case <-time.After(hold - time.Since(began)):
	case <-ctx.Done():
		t.Problem = "отменено"
		return t
	}
	if again := measure(ping, 3); again.Loss >= 1 {
		t.Problem = fmt.Sprintf("обрыв через %.0f с (вероятно, DPI)", hold.Seconds())
		return t
	}
	t.Works, t.Slow = true, m.RTT > l.RTT
	return t
}
