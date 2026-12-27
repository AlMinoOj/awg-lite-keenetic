package manager

import (
	"context"
	"errors"
)

// ExitIP asks through the tunnel which address the internet sees. The answer
// goes to the one who asked; it is neither stored nor logged.
func (m *Manager) ExitIP(ctx context.Context, id string) (string, error) {
	r, err := m.runner(id)
	if err != nil {
		return "", err
	}
	iface, err := r.running()
	if err != nil {
		return "", err
	}
	return m.net.exitIP(ctx, iface)
}

// Speed measures the tunnel in one direction and returns Mbit/s.
func (m *Manager) Speed(ctx context.Context, id string, up bool) (float64, error) {
	r, err := m.runner(id)
	if err != nil {
		return 0, err
	}
	iface, err := r.running()
	if err != nil {
		return 0, err
	}
	if !m.speeding.TryLock() {
		return 0, errors.New("уже идёт другой тест скорости")
	}
	defer m.speeding.Unlock()
	// a full tunnel answers pings late or not at all: that is not a reason to
	// heal it
	defer r.pauseChecks()()
	return m.net.speed(ctx, iface, up)
}

// running returns the interface of a tunnel that is up.
func (r *runner) running() (iface string, err error) {
	t, ok := r.m.st.Tunnel(r.id)
	if !ok {
		return "", errNoTunnel
	}
	if s := r.session(); s == nil || s.dev == nil {
		return "", errors.New("туннель не запущен")
	}
	return t.Iface, nil
}

func (r *runner) pauseChecks() (resume func()) {
	r.mu.Lock()
	r.paused++
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.paused--
		r.mu.Unlock()
	}
}
