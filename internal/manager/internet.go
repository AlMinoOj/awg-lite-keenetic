package manager

import (
	"context"
	"slices"
	"sync"
	"time"
)

// internet remembers what is known about the provider's connection. Without
// it no replacement for a tunnel can be found, so there is no point in healing.
type internet struct {
	mu    sync.Mutex
	seen  bool // the check has succeeded once, so its failure means something
	asked time.Time
	down  bool // the last answer
}

const askAgain = 5 * time.Second // several tunnels fail at the same moment

// offline tells whether the provider's connection is surely down. If in doubt
// it says no: a needless healing does less harm than none at all.
func (m *Manager) offline(ctx context.Context) bool {
	w := &m.wan
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.asked.IsZero() && time.Since(w.asked) < m.time.askAgain {
		return w.down
	}
	route, err := m.net.route()
	if route != "" && slices.Contains(m.usedIfaces(), route) {
		return false // all traffic goes through a tunnel, perhaps this very one
	}
	online := m.net.online(ctx, m.st.Settings().Mark())
	if ctx.Err() != nil {
		return false
	}
	if online {
		w.seen = true
	}
	noRoute := err == nil && route == ""
	w.asked, w.down = time.Now(), !online && (w.seen || noRoute)
	return w.down
}

// learnOnline makes sure, while everything works, that the check can succeed
// here at all: some networks let none of its servers through.
func (m *Manager) learnOnline(ctx context.Context) {
	m.wan.mu.Lock()
	known := m.wan.seen || !m.wan.asked.IsZero() && time.Since(m.wan.asked) < time.Minute
	m.wan.mu.Unlock()
	if !known {
		m.offline(ctx)
	}
}
