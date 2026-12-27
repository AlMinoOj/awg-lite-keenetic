// Package health decides whether a tunnel works. Measuring (Prober) is kept
// apart from deciding (Health), so the rules can be tested without a network.
package health

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	maxSamples = 90
	// below this RTT, growth relative to the usual RTT is noise
	minSlowRTT = 50

	firstBackoff = time.Minute
	maxBackoff   = 10 * time.Minute
)

// Limits are the thresholds of a working tunnel.
type Limits struct {
	Loss         float64 // 0..1
	RTT          float64 // ms
	RTTFactor    float64 // times the usual RTT
	HandshakeAge time.Duration
	Fails        int           // bad checks in a row before healing
	Cooldown     time.Duration // between healings
}

// Measurement is what one check saw.
type Measurement struct {
	At           time.Time
	Loss         float64 // 0..1
	RTT          float64 // ms, 0 without replies
	HandshakeAge time.Duration
	NoHandshake  bool  // none since the start; HandshakeAge is the uptime
	Err          error // the check itself failed
}

// Sample is one judged measurement, as shown in the panel.
type Sample struct {
	Time   time.Time `json:"t"`
	RTT    float64   `json:"rtt"`
	Loss   float64   `json:"loss"`
	HSAge  float64   `json:"hs_age"`
	Bad    bool      `json:"bad"`
	Reason string    `json:"reason,omitempty"`
}

// Verdict is the outcome of one check.
type Verdict struct {
	Sample
	Degraded bool // this check made the tunnel count as broken
	HealDue  bool // the tunnel is broken and may be healed now
	Worse    bool // it was only slow when the last healing gave up; now it is dead
}

// Outcome is how a healing ended.
type Outcome int

const (
	Replaced      Outcome = iota // the tunnel works again
	NothingFound                 // no working connection
	NothingFaster                // it works, but over the RTT limit like all others
)

// Health is the history of one tunnel. The zero value is a tunnel that has
// not been checked yet. It is not safe for concurrent use.
type Health struct {
	samples  []Sample
	baseline float64 // usual RTT, ms
	fails    int
	lastHeal time.Time
	backoff  time.Duration
	slow     bool // the backoff is there only because nothing was faster
}

// Observe judges a measurement and adds it to the history.
func (h *Health) Observe(m Measurement, l Limits) Verdict {
	reasons := l.problems(m)
	if m.RTT <= l.RTT && h.baseline > 0 && m.RTT > h.baseline*l.RTTFactor && m.RTT > minSlowRTT {
		reasons = append(reasons, fmt.Sprintf("RTT %.0f мс > %.1f× базового %.0f", m.RTT, l.RTTFactor, h.baseline))
	}
	if m.HandshakeAge > l.HandshakeAge {
		if m.NoHandshake {
			reasons = append(reasons, "рукопожатия не было")
		} else {
			reasons = append(reasons, fmt.Sprintf("рукопожатие %.0f с назад", m.HandshakeAge.Seconds()))
		}
	}
	v := Verdict{Sample: Sample{
		Time: m.At, RTT: m.RTT, Loss: m.Loss, HSAge: m.HandshakeAge.Seconds(),
		Bad: len(reasons) > 0, Reason: strings.Join(reasons, "; "),
	}}
	h.samples = append(h.samples, v.Sample)
	if n := len(h.samples) - maxSamples; n > 0 {
		h.samples = slices.Delete(h.samples, 0, n)
	}
	if !v.Bad {
		h.fails = 0
		if h.baseline == 0 {
			h.baseline = m.RTT
		} else {
			h.baseline = 0.9*h.baseline + 0.1*m.RTT
		}
		return v
	}
	h.fails++
	if h.slow && len(l.broken(m)) > 0 {
		h.slow, h.backoff, v.Worse = false, 0, true
	}
	v.Degraded = h.fails == l.Fails
	v.HealDue = h.fails >= l.Fails && m.At.Sub(h.lastHeal) >= l.Cooldown+h.backoff
	return v
}

// Reset forgets what is known about the connection: it has been replaced.
// The samples stay on the chart.
func (h *Health) Reset() { h.fails, h.baseline = 0, 0 }

// Healed records the end of a healing. After a failed one the next has to
// wait, longer each time.
func (h *Health) Healed(o Outcome, at time.Time) {
	h.lastHeal = at
	h.slow = o == NothingFaster
	if o == Replaced {
		h.Reset()
		h.backoff = 0
		return
	}
	h.backoff = min(max(2*h.backoff, firstBackoff), maxBackoff)
}

// History returns the recent samples, the usual RTT and the number of bad
// checks in a row.
func (h *Health) History() (samples []Sample, baseline float64, fails int) {
	return slices.Clone(h.samples), h.baseline, h.fails
}

// problems lists what is wrong with the path itself.
func (l Limits) problems(m Measurement) []string {
	out := l.broken(m)
	if len(out) == 0 && m.RTT > l.RTT {
		out = append(out, fmt.Sprintf("RTT %.0f мс > %.0f", m.RTT, l.RTT))
	}
	return out
}

// broken lists why the path cannot be used at all; a slow one still can.
func (l Limits) broken(m Measurement) []string {
	switch {
	case m.Err != nil:
		return []string{"ping: " + m.Err.Error()}
	case m.Loss >= 1:
		return []string{"трафик не проходит"}
	case m.Loss > l.Loss:
		return []string{fmt.Sprintf("потери %.0f%%", m.Loss*100)}
	}
	return nil
}
