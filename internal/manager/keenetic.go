package manager

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/keenetic"
	"awg-lite/internal/store"
)

// WARP's own resolvers, bound to a WARP tunnel's interface by default.
var warpDNS = []string{"1.1.1.1", "1.0.0.1"}

// ndm is the Keenetic firmware integration (OpkgTun records through RCI).
type ndm struct {
	c     *keenetic.Client
	avail bool

	mu    sync.Mutex
	timer *time.Timer
}

func newNDM(ctx context.Context) *ndm {
	c := keenetic.New()
	return &ndm{c: c, avail: c.Available(ctx)}
}

// ndmOn reports whether tunnels are registered in the firmware.
func (m *Manager) ndmOn() bool {
	return m.kn != nil && m.kn.avail && !m.st.Settings().KeeneticOff
}

// KeeneticInfo describes the integration for the UI.
func (m *Manager) KeeneticInfo() map[string]any {
	return map[string]any{"available": m.kn != nil && m.kn.avail, "enabled": m.ndmOn()}
}

// DNSOf returns the name servers bound to a tunnel's firmware interface: the
// tunnel's own list, else WARP's resolvers or the config's IPv4 DNS.
func DNSOf(t *store.Tunnel, cfg *awgconf.Config) []string {
	if len(t.DNS) > 0 {
		return append([]string(nil), t.DNS...)
	}
	if t.Kind == "warp" {
		return append([]string(nil), warpDNS...)
	}
	var out []string
	if cfg != nil {
		for _, d := range cfg.Interface.DNS {
			if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil && a.Is4() {
				out = append(out, a.String())
			}
		}
	}
	return out
}

// ParseDNS parses a comma/space separated list of IPv4 resolvers.
func ParseDNS(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' }) {
		a, err := netip.ParseAddr(f)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("DNS: %q — не IPv4-адрес", f)
		}
		if !seen[a.String()] {
			seen[a.String()] = true
			out = append(out, a.String())
		}
	}
	return out, nil
}

// ndmPrepare creates/updates the tunnel's OpkgTun record so the firmware
// provides the device, then waits for it. up=false only updates the record.
func (m *Manager) ndmPrepare(t *store.Tunnel, cfg *awgconf.Config, up bool) error {
	rec := keenetic.RecOf(t.Iface)
	if rec == "" || !m.ndmOn() {
		return nil
	}
	ctx, cancel := context.WithTimeout(m.ctx, 20*time.Second)
	defer cancel()
	// No address in the firmware config: every WARP account has the same
	// 172.16.0.2/32 and the firmware refuses a network used twice. It still
	// sees the kernel address awg-lite sets, and the interface is connected.
	w := keenetic.Want{Name: rec, Desc: t.Name, MTU: mtuOf(cfg), Up: up, DNS: DNSOf(t, cfg)}
	changed, err := m.kn.c.Ensure(ctx, w, nil)
	if changed {
		m.ndmSaveSoon()
		// The firmware drops the device's kernel address when it clears the
		// record's address; put it back once it has settled.
		if up && len(addrsOf(cfg)) > 0 {
			dev, addrs := t.Iface, addrsOf(cfg)
			time.AfterFunc(2*time.Second, func() {
				if _, e := net.InterfaceByName(dev); e == nil {
					if e := engine.SetAddrs(dev, addrs); e != nil {
						m.logf(t.Name, "warn", "адрес %s: %v", dev, e)
					}
				}
			})
		}
	}
	if up {
		if e := keenetic.WaitDevice(ctx, t.Iface, 5*time.Second); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// ndmSetUp switches the record up/down (best effort).
func (m *Manager) ndmSetUp(t *store.Tunnel, up bool) {
	rec := keenetic.RecOf(t.Iface)
	if rec == "" || !m.ndmOn() {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
	defer cancel()
	if err := m.kn.c.SetUp(ctx, rec, up); err != nil {
		m.logf(t.Name, "warn", "Keenetic: %v", err)
	}
}

// ndmRemove deletes the tunnel's record (and its device).
func (m *Manager) ndmRemove(t *store.Tunnel) {
	rec := keenetic.RecOf(t.Iface)
	if rec == "" || m.kn == nil || !m.kn.avail {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, 20*time.Second)
	defer cancel()
	recs, err := m.kn.c.Records(ctx)
	if err != nil {
		m.logf(t.Name, "warn", "Keenetic: %v", err)
		return
	}
	if r, ok := recs[rec]; !ok || strings.HasPrefix(r.Description, "firc:") {
		return
	}
	if err := m.kn.c.Remove(ctx, rec, t.Iface); err != nil {
		m.logf(t.Name, "warn", "Keenetic: %v", err)
		return
	}
	m.logf(t.Name, "info", "интерфейс %s удалён из Keenetic", rec)
	m.ndmSaveSoon()
}

// ndmSaveSoon saves the firmware config a moment after the last change, so a
// batch of changes (e.g. at startup) costs one write to flash.
func (m *Manager) ndmSaveSoon() {
	m.kn.mu.Lock()
	defer m.kn.mu.Unlock()
	if m.kn.timer != nil {
		m.kn.timer.Stop()
	}
	m.kn.timer = time.AfterFunc(3*time.Second, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if err := m.kn.c.Save(ctx); err != nil {
			m.logf("", "warn", "Keenetic: сохранение конфигурации: %v", err)
		}
	})
}

// ndmFlush runs a pending save now (on shutdown).
func (m *Manager) ndmFlush() {
	if m.kn == nil {
		return
	}
	m.kn.mu.Lock()
	t := m.kn.timer
	m.kn.timer = nil
	m.kn.mu.Unlock()
	if t != nil && t.Stop() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		_ = m.kn.c.Save(ctx)
	}
}

var autoIface = regexp.MustCompile(`^awg[0-9]+$`)

// ndmAlloc picks a free opkgtunN for a new tunnel.
func (m *Manager) ndmAlloc(extra map[int]bool) (string, error) {
	ctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
	defer cancel()
	recs, err := m.kn.c.Records(ctx)
	if err != nil {
		return "", err
	}
	used := map[int]bool{}
	for n := range extra {
		used[n] = true
	}
	for dev := range m.reservedIfaces() {
		if n, ok := keenetic.DevIndex(dev); ok {
			used[n] = true
		}
	}
	for _, t := range m.st.Tunnels() {
		if n, ok := keenetic.DevIndex(t.Iface); ok {
			used[n] = true
		}
	}
	n, err := keenetic.FreeIndex(recs, used)
	if err != nil {
		return "", err
	}
	return keenetic.DevName(n), nil
}

// ndmMigrate moves tunnels with automatic awgN names to firmware-provided
// opkgtunN devices. Runs before tunnels start.
func (m *Manager) ndmMigrate() {
	if !m.ndmOn() {
		return
	}
	taken := map[int]bool{}
	for _, t := range m.st.Tunnels() {
		if !autoIface.MatchString(t.Iface) {
			continue
		}
		dev, err := m.ndmAlloc(taken)
		if err != nil {
			m.logf(t.Name, "warn", "Keenetic: %s остаётся без регистрации: %v", t.Iface, err)
			continue
		}
		n, _ := keenetic.DevIndex(dev)
		taken[n] = true
		old := t.Iface
		t.Iface = dev
		if err := m.st.PutTunnel(t); err != nil {
			m.logf(t.Name, "error", "сохранение: %v", err)
			continue
		}
		m.logf(t.Name, "info", "интерфейс %s → %s (в Keenetic: %s)", old, dev, keenetic.RecOf(dev))
	}
}
