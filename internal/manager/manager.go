// Package manager runs the tunnels. Each tunnel is owned by a runner (see
// runner.go), which also watches and heals it; Manager keeps the list, creates
// tunnels and answers the panel.
package manager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/health"
	"awg-lite/internal/keenetic"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

var errNoTunnel = errors.New("туннель не найден")

// Manager is the application core.
type Manager struct {
	st  *store.Store
	ctx context.Context

	// the network; tests replace it
	net   network
	probe health.Prober
	find  *warp.Finder
	time  timing

	mu        sync.Mutex
	runners   map[string]*runner
	events    []Event
	eventsMax int
	jobs      map[string]*Job
	reserved  map[string]bool // interfaces of tunnels being created or deleted
	allocMu   sync.Mutex      // serialises reserveIface

	wan      internet
	speeding sync.Mutex // held during a speed test: two would spoil each other

	kn *keenetic.Interfaces // nil or inactive outside a Keenetic
}

// New creates a manager.
func New(ctx context.Context, st *store.Store) *Manager {
	m := newManager(ctx, st)
	m.kn = keenetic.Open(ctx, st.Settings().KeeneticOff, keenetic.System{Exists: m.net.exists, SetAddrs: m.net.setAddrs},
		func(tunnel, msg string) { m.logf(tunnel, "warn", "Keenetic: %s", msg) })
	m.applyLogSettings(st.Settings())
	m.kn.Watch(ctx, m.firmwareFound)
	return m
}

func newManager(ctx context.Context, st *store.Store) *Manager {
	return &Manager{
		st: st, ctx: ctx,
		net: routerNetwork, probe: health.NewProber(), find: warp.NewFinder(), time: defaultTiming,
		runners: map[string]*runner{}, jobs: map[string]*Job{}, reserved: map[string]bool{},
	}
}

// Store exposes the store.
func (m *Manager) Store() *store.Store { return m.st }

// runner returns the owner of an existing tunnel.
func (m *Manager) runner(id string) (*runner, error) {
	if _, ok := m.st.Tunnel(id); !ok {
		return nil, errNoTunnel
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runners[id]
	if r == nil {
		r = &runner{m: m, id: id}
		m.runners[id] = r
	}
	return r, nil
}

// Start brings a tunnel up and starts watching it. If that fails, an enabled
// tunnel is retried in the background until it starts or is stopped.
func (m *Manager) Start(id string) error {
	r, err := m.runner(id)
	if err != nil {
		return err
	}
	return r.Start()
}

// Restart recreates the interface (needed for MTU changes).
func (m *Manager) Restart(id string) error {
	r, err := m.runner(id)
	if err != nil {
		return err
	}
	return r.Restart()
}

// SetEnabled persists enabled and starts/stops the tunnel.
func (m *Manager) SetEnabled(id string, on bool) error {
	r, err := m.runner(id)
	if err != nil {
		return err
	}
	return r.SetEnabled(on)
}

// Heal starts healing manually.
func (m *Manager) Heal(id string) error {
	r, err := m.runner(id)
	if err != nil {
		return err
	}
	return r.Heal()
}

// Update applies a patch and hot-reapplies the tunnel.
func (m *Manager) Update(id string, p TunnelPatch) ([]string, error) {
	r, err := m.runner(id)
	if err != nil {
		return nil, err
	}
	return r.Update(p)
}

// Delete removes a tunnel.
func (m *Manager) Delete(id string) error {
	r, err := m.runner(id)
	if err != nil {
		return err
	}
	if err := r.Delete(); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.runners, id)
	m.mu.Unlock()
	return nil
}

// StartAll brings up every enabled tunnel after awg-lite itself has started,
// all at once: one that waits for DNS must not hold up the others. It may run
// while the panel is in use already: a tunnel the user has got to first is left
// alone.
func (m *Manager) StartAll() {
	m.each(func(r *runner) error { return r.StartFirst() })
}

// firmwareFound takes in the firmware when it has answered late.
func (m *Manager) firmwareFound() {
	m.logf("", "info", "прошивка Keenetic ответила, туннели регистрируются")
	m.each(func(r *runner) error {
		if t, ok := m.st.Tunnel(r.id); !ok || !keenetic.Provides(t.Iface) {
			return nil
		}
		return r.Reregister()
	})
}

// each runs fn for every tunnel at the same time and waits for all.
func (m *Manager) each(fn func(*runner) error) {
	var wg sync.WaitGroup
	for _, t := range m.st.Tunnels() {
		r, err := m.runner(t.ID)
		if err != nil {
			continue
		}
		wg.Go(func() {
			if err := fn(r); err != nil && !errors.Is(err, errSuperseded) {
				m.logf(t.Name, "error", "запуск: %v", err)
			}
		})
	}
	wg.Wait()
}

// StopAll stops every tunnel (on shutdown).
func (m *Manager) StopAll() {
	m.mu.Lock()
	rs := make([]*runner, 0, len(m.runners))
	for _, r := range m.runners {
		rs = append(rs, r)
	}
	m.mu.Unlock()
	for _, r := range rs {
		r.Stop()
	}
	m.kn.Close()
}

// ChangeSettings checks, saves and applies new settings. The warnings say what
// was corrected and what needs a restart. On an error nothing changes.
func (m *Manager) ChangeSettings(ns store.Settings) (warns []string, err error) {
	ns.ProbeTarget = strings.TrimSpace(ns.ProbeTarget)
	if err := ns.Check(); err != nil {
		return nil, err
	}
	warns = ns.Normalize()
	var old store.Settings
	err = m.st.Update(func(st *store.State) error {
		old, st.Settings = st.Settings, ns
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.applyLogSettings(ns)
	if old.Listen != ns.Listen {
		warns = append(warns, "адрес веб-интерфейса изменится после перезапуска сервиса")
	}
	if old.Fwmark != ns.Fwmark {
		warns = append(warns, "fwmark применится после перезапуска туннелей")
	}
	if old.KeeneticOff != ns.KeeneticOff {
		warns = append(warns, "регистрация туннелей в Keenetic изменится после перезапуска сервиса")
	}
	return warns, nil
}

// EffectiveConfig computes the config that runs on the device.
func EffectiveConfig(t *store.Tunnel) (*awgconf.Config, error) {
	if t.Kind == "warp" {
		if t.Warp == nil {
			return nil, errors.New("нет данных WARP")
		}
		cfg := t.Warp.Recipe.Config(t.Warp.Account.Identity(), t.Warp.Endpoint, t.MTU)
		return cfg, cfg.Validate()
	}
	if t.Config == nil {
		return nil, errors.New("нет конфигурации")
	}
	cfg := t.Config.Clone()
	if t.MTU > 0 {
		cfg.Interface.MTU = t.MTU
	}
	return cfg, cfg.Validate()
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func addrsOf(cfg *awgconf.Config) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range cfg.Interface.Address {
		if !strings.Contains(a, "/") {
			if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
				a += "/32"
			}
		}
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

func mtuOf(cfg *awgconf.Config) int {
	if cfg.Interface.MTU > 0 {
		return cfg.Interface.MTU
	}
	return 1280
}

func endpointOf(cfg *awgconf.Config) string {
	if len(cfg.Peers) > 0 {
		return cfg.Peers[0].Endpoint
	}
	return ""
}

// reserveIface picks a free interface name for a new tunnel and holds it
// until release, so tunnels created at the same time don't share one. The
// lowest free number is taken: after deleting opkgtun0 the next tunnel gets
// opkgtun0 again.
func (m *Manager) reserveIface() (iface string, release func()) {
	m.allocMu.Lock()
	defer m.allocMu.Unlock()
	iface = m.nextIface()
	return iface, m.hold(iface)
}

// hold keeps an interface name from being given to a new tunnel.
func (m *Manager) hold(iface string) (release func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reserved[iface] = true
	return func() {
		m.mu.Lock()
		delete(m.reserved, iface)
		m.mu.Unlock()
	}
}

// usedIfaces lists the interfaces of all tunnels, also of those being created.
func (m *Manager) usedIfaces() []string {
	var out []string
	for _, t := range m.st.Tunnels() {
		out = append(out, t.Iface)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for iface := range m.reserved {
		out = append(out, iface)
	}
	return out
}

// nextIface returns a free interface name: one provided by the Keenetic
// firmware when the integration is on, else awgN.
func (m *Manager) nextIface() string {
	used := m.usedIfaces()
	if m.kn.Enabled() {
		dev, err := m.kn.Allocate(m.ctx, used)
		if err == nil {
			return dev
		}
		m.logf("", "warn", "Keenetic: %v; интерфейс будет без регистрации", err)
	}
	for i := 0; ; i++ {
		if n := fmt.Sprintf("awg%d", i); !slices.Contains(used, n) && !m.net.exists(n) {
			return n
		}
	}
}

// Import adds a tunnel from .conf text or vpn:// link.
func (m *Manager) Import(name, text string) (*store.Tunnel, []string, error) {
	cfg, warns, err := awgconf.ParseAny(text)
	if err != nil {
		return nil, warns, err
	}
	iface, release := m.reserveIface()
	defer release()
	if name == "" {
		name = iface
	}
	t := &store.Tunnel{ID: newID(), Name: name, Iface: iface, Enabled: true, Monitor: true, Created: time.Now()}
	// WARP configs get self-healing
	if len(cfg.Peers) == 1 && cfg.Peers[0].PublicKey == warp.PeerPublicKey {
		addr := ""
		for _, p := range addrsOf(cfg) {
			addr = p.Addr().String()
			break
		}
		t.Kind = "warp"
		t.MTU = cfg.Interface.MTU
		dropped := cfg.DropServerSide()
		if len(dropped) > 0 {
			warns = append(warns, "для WARP отключены серверные параметры: "+strings.Join(dropped, ", "))
		}
		t.Warp = &store.WarpInfo{
			Account:  warp.Account{PrivateKey: cfg.Interface.PrivateKey, PeerKey: warp.PeerPublicKey, AddrV4: addr, Created: time.Now()},
			Recipe:   warp.Recipe{Profile: warp.ProfileImported, Params: cfg.Interface.AWG, Keepalive: cfg.Peers[0].PersistentKeepalive},
			Endpoint: cfg.Peers[0].Endpoint,
		}
		warns = append(warns, "обнаружен конфиг WARP: включён мониторинг, самолечение можно включить в настройках туннеля")
	} else {
		t.Kind = "import"
		t.Config = cfg
	}
	var dropV6 bool
	for _, a := range cfg.Interface.Address {
		if strings.Contains(a, ":") {
			dropV6 = true
		}
	}
	if dropV6 {
		warns = append(warns, "IPv6-адреса интерфейса игнорируются (только IPv4)")
	}
	run, err := EffectiveConfig(t)
	if err == nil {
		err = engine.Check(run)
	}
	if err != nil {
		return nil, warns, err
	}
	if err := m.st.PutTunnel(t); err != nil {
		return nil, warns, err
	}
	m.logf(t.Name, "info", "импортирован конфиг (%s, AWG %s)", t.Kind, cfg.Version())
	if err := m.Start(t.ID); err != nil {
		return t, warns, fmt.Errorf("сохранён, но не запустился: %w", err)
	}
	return t, warns, nil
}
