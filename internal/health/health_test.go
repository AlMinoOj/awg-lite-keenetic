package health

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"awg-lite/internal/pkt"
)

var limits = Limits{Loss: 0.3, RTT: 300, RTTFactor: 3, HandshakeAge: 180 * time.Second, Fails: 3, Cooldown: time.Minute}

func TestRules(t *testing.T) {
	good := Measurement{RTT: 40, HandshakeAge: 10 * time.Second}
	with := func(fn func(*Measurement)) Measurement { m := good; fn(&m); return m }
	for name, c := range map[string]struct {
		m    Measurement
		want string // part of the reason; "" = healthy
	}{
		"healthy":           {good, ""},
		"loss at the limit": {with(func(m *Measurement) { m.Loss = 0.3 }), ""},
		"loss":              {with(func(m *Measurement) { m.Loss = 0.4 }), "потери 40%"},
		"no replies":        {with(func(m *Measurement) { m.Loss, m.RTT = 1, 0 }), "трафик не проходит"},
		"slow":              {with(func(m *Measurement) { m.RTT = 301 }), "RTT 301 мс > 300"},
		"slower than usual": {with(func(m *Measurement) { m.RTT = 121 }), "базового 40"},
		"three times is ok": {with(func(m *Measurement) { m.RTT = 119 }), ""},
		"old handshake":     {with(func(m *Measurement) { m.HandshakeAge = 181 * time.Second }), "рукопожатие 181 с назад"},
		"never shook hands": {with(func(m *Measurement) { m.HandshakeAge, m.NoHandshake = 181*time.Second, true }), "рукопожатия не было"},
		"just started":      {with(func(m *Measurement) { m.HandshakeAge, m.NoHandshake = time.Second, true }), ""},
		"the ping failed":   {with(func(m *Measurement) { m.Err, m.Loss = errors.New("no device"), 1 }), "ping: no device"},
	} {
		var h Health
		h.Observe(good, limits) // usual RTT 40
		v := h.Observe(c.m, limits)
		if v.Bad != (c.want != "") || !strings.Contains(v.Reason, c.want) {
			t.Errorf("%s: bad %v, %q", name, v.Bad, v.Reason)
		}
	}
	// 100% loss is never healthy, even if the limit says so
	l := limits
	l.Loss = 1
	if v := new(Health).Observe(Measurement{Loss: 1}, l); !v.Bad {
		t.Error("a dead tunnel passed with a 100% loss limit")
	}
	// a fast tunnel may triple its RTT
	var h Health
	h.Observe(Measurement{RTT: 5}, limits)
	if h.Observe(Measurement{RTT: 45}, limits).Bad {
		t.Error("5 → 45 ms is not a problem")
	}
}

func TestHealDue(t *testing.T) {
	var h Health
	now := time.Now()
	bad := func(after time.Duration) Verdict {
		return h.Observe(Measurement{At: now.Add(after), Loss: 1}, limits)
	}
	for i, want := range []Verdict{{}, {}, {Degraded: true, HealDue: true}, {HealDue: true}} {
		if v := bad(0); v.Degraded != want.Degraded || v.HealDue != want.HealDue {
			t.Fatalf("check %d: %+v", i+1, v)
		}
	}
	// each failed healing doubles the extra pause, up to ten minutes
	for i, wait := range []time.Duration{2, 3, 5, 9, 11, 11} {
		h.Healed(NothingFound, now)
		if bad(wait*time.Minute-time.Second).HealDue || !bad(wait*time.Minute).HealDue {
			t.Fatalf("after failure %d healing should be due in %d min", i+1, wait)
		}
	}
	h.Healed(Replaced, now)
	if _, base, fails := h.History(); fails != 0 || base != 0 {
		t.Fatal("a healed tunnel starts afresh")
	}
	bad(time.Hour)
	bad(time.Hour)
	h.Observe(Measurement{At: now.Add(time.Hour), RTT: 40}, limits)
	if bad(time.Hour).HealDue {
		t.Fatal("one good check must reset the count")
	}
}

// Waiting is right while the tunnel is merely slow, not once it is dead.
func TestSlowThenDead(t *testing.T) {
	var h Health
	now := time.Now()
	slow := Measurement{At: now.Add(limits.Cooldown), RTT: 400}
	dead := Measurement{At: now.Add(limits.Cooldown), Loss: 1}
	for range 5 {
		h.Healed(NothingFaster, now)
	}
	for range 5 {
		if v := h.Observe(slow, limits); v.HealDue || v.Worse {
			t.Fatal("a slow tunnel must wait")
		}
	}
	if v := h.Observe(dead, limits); !v.HealDue || !v.Worse {
		t.Fatalf("a dead tunnel must not: %+v", v)
	}
	h.Healed(NothingFound, now)
	if v := h.Observe(dead, limits); v.HealDue || v.Worse {
		t.Fatal("nothing was found just now")
	}
}

func TestHistoryIsBounded(t *testing.T) {
	var h Health
	for i := range 3 * maxSamples {
		h.Observe(Measurement{RTT: float64(i)}, Limits{RTT: 1e9, RTTFactor: 1e9, Fails: 1})
	}
	s, _, _ := h.History()
	if len(s) != maxSamples || s[len(s)-1].RTT != 3*maxSamples-1 {
		t.Fatalf("%d samples", len(s))
	}
}

type fakeNet struct {
	replies []int // received per ping series; the last one repeats
	pinged  []netip.Addr
	ips     []netip.Addr
	rtt     time.Duration // 0 = 20 ms
}

func (n *fakeNet) prober() Prober {
	return Prober{
		Hold: time.Millisecond,
		Ping: func(_ context.Context, _ string, _, dst netip.Addr, count int, _, _ time.Duration) (pkt.PingResult, error) {
			got := n.replies[min(len(n.pinged), len(n.replies)-1)]
			n.pinged = append(n.pinged, dst)
			r := pkt.PingResult{Sent: count, Recv: got}
			for range got {
				r.RTTs = append(r.RTTs, cmp.Or(n.rtt, 20*time.Millisecond))
			}
			return r, nil
		},
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			if n.ips == nil {
				return nil, errors.New("no such host")
			}
			return n.ips, nil
		},
	}
}

func TestTarget(t *testing.T) {
	a := netip.MustParseAddr
	for want, ips := range map[string][]netip.Addr{
		"1.1.1.1": nil, // not resolved
		"5.6.7.8": {a("2606:4700::1"), a("::ffff:5.6.7.8")},
	} {
		n := &fakeNet{ips: ips, replies: []int{5}}
		m := n.prober().Measure(context.Background(), Path{Target: "x", Count: 5})
		if m.Loss != 0 || m.RTT != 20 || n.pinged[0].String() != want {
			t.Errorf("%+v, pinged %v, want %s", m, n.pinged, want)
		}
	}
}

func TestTry(t *testing.T) {
	for name, c := range map[string]struct {
		replies []int
		rtt     time.Duration
		want    Trial
	}{
		"steady":            {[]int{5, 3}, 20, Trial{Works: true}},
		"slow":              {[]int{5, 3}, 400, Trial{Works: true, Slow: true}},
		"cut after a while": {[]int{5, 0}, 20, Trial{Problem: "обрыв"}},
		"slow and cut":      {[]int{5, 0}, 400, Trial{Problem: "обрыв"}},
		"too lossy":         {[]int{3, 3}, 20, Trial{Problem: "потери 40%"}},
		"dead":              {[]int{0}, 20, Trial{Problem: "трафик не проходит"}},
	} {
		n := &fakeNet{replies: c.replies, rtt: c.rtt * time.Millisecond}
		got := n.prober().Try(context.Background(), Path{Count: 5}, limits)
		if got.Works != c.want.Works || got.Slow != c.want.Slow || !strings.HasPrefix(got.Problem, c.want.Problem) || got.Good() != (c.want.Works && !c.want.Slow) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := (&fakeNet{replies: []int{5}}).prober()
	p.Hold = time.Hour
	if got := p.Try(ctx, Path{Count: 5}, limits); got.Works {
		t.Error("a cancelled trial passed")
	}
}

// Whatever passes a trial must pass the periodic check too: when the two
// disagreed, a tunnel was replaced over and over.
func TestTrialAgreesWithChecks(t *testing.T) {
	for _, recv := range []int{0, 1, 3, 4, 5} {
		for _, rtt := range []time.Duration{20, 299, 300, 301, 900} {
			n := &fakeNet{replies: []int{recv}, rtt: rtt * time.Millisecond}
			p, path := n.prober(), Path{Count: 5}
			good := p.Try(context.Background(), path, limits).Good()
			if bad := new(Health).Observe(p.Measure(context.Background(), path), limits).Bad; good == bad {
				t.Errorf("%d/5 replies, %d ms: trial good %v, check bad %v", recv, rtt, good, bad)
			}
		}
	}
}
