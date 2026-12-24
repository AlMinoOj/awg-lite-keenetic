package manager

import (
	"context"
	"errors"
	"time"

	"awg-lite/internal/engine"
)

// Some networks (anycast load balancers, DPI) drop a particular UDP 5-tuple
// while others to the same endpoint work. A fresh local port gives a new
// 5-tuple, so before replacing the endpoint we try a few new ports.

const (
	portTries    = 5
	portWait     = 6 * time.Second
	startupGrace = 6 * time.Second
)

var errFixedPort = errors.New("в конфиге задан ListenPort, смена порта невозможна")

// rotatePort moves the tunnel to a new random local port and re-applies the
// peers so a handshake is initiated immediately from the new port.
func (m *Manager) rotatePort(ctx context.Context, id string) error {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return errors.New("туннель не найден")
	}
	m.mu.Lock()
	r := m.rt[id]
	m.mu.Unlock()
	if r == nil || r.dev == nil {
		return errors.New("туннель не запущен")
	}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return err
	}
	if cfg.Interface.ListenPort > 0 {
		return errFixedPort
	}
	if err := r.dev.Rebind(); err != nil {
		return err
	}
	return r.dev.Apply(ctx, cfg, m.st.Settings().Fwmark, nil)
}

// waitFreshHandshake waits for a handshake newer than since.
func waitFreshHandshake(ctx context.Context, dev *engine.Device, since time.Time, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if dev.LastHandshake().After(since) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	return false
}

// tryPorts rotates the local port up to tries times until a fresh handshake
// completes. Returns the number of rotations used and success.
func (m *Manager) tryPorts(ctx context.Context, id string, tries int, stage func(n int)) (int, bool) {
	m.mu.Lock()
	r := m.rt[id]
	m.mu.Unlock()
	if r == nil || r.dev == nil {
		return 0, false
	}
	for i := 1; i <= tries; i++ {
		if stage != nil {
			stage(i)
		}
		since := time.Now()
		if err := m.rotatePort(ctx, id); err != nil {
			return i - 1, false
		}
		if waitFreshHandshake(ctx, r.dev, since, portWait) {
			return i, true
		}
		if ctx.Err() != nil {
			return i, false
		}
	}
	return tries, false
}

// startupHandshake gives a freshly started tunnel a few local ports to find
// a working 5-tuple before regular monitoring begins.
func (m *Manager) startupHandshake(ctx context.Context, id string) {
	m.mu.Lock()
	r := m.rt[id]
	m.mu.Unlock()
	if r == nil || r.dev == nil {
		return
	}
	if waitFreshHandshake(ctx, r.dev, time.Time{}, startupGrace) {
		return
	}
	t, _ := m.st.Tunnel(id)
	if t == nil {
		return
	}
	n, ok := m.tryPorts(ctx, id, portTries, nil)
	if ok {
		m.logf(t.Name, "info", "рукопожатие получено после смены локального порта (%d)", n)
	} else if ctx.Err() == nil && n > 0 {
		m.logf(t.Name, "warn", "нет рукопожатия и после %d смен локального порта", n)
	}
}
