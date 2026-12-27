// Package manager owns tunnel lifecycles, the health monitor and WARP
// self-healing.
package manager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/keenetic"
	"awg-lite/internal/logfile"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// Event is a log line shown in the UI.
type Event struct {
	Time   time.Time `json:"time"`
	Tunnel string    `json:"tunnel,omitempty"`
	Level  string    `json:"level"`
	Msg    string    `json:"msg"`
}

// Sample is one monitor measurement.
type Sample struct {
	Time   time.Time `json:"t"`
	RTT    float64   `json:"rtt"`
	Loss   float64   `json:"loss"`
	HSAge  float64   `json:"hs_age"`
	Bad    bool      `json:"bad"`
	Reason string    `json:"reason,omitempty"`
}

type runtime struct {
	dev       *engine.Device
	cancel    context.CancelFunc
	healCtx   context.Context
	started   time.Time
	samples   []Sample
	baseline  float64
	fails     int
	healing   bool
	lastHeal  time.Time
	backoff   time.Duration
	status    string // up, degraded, healing, down, error
	err       string
	healStage string
}

// Job is an async operation (WARP creation, manual scan).
type Job struct {
	ID       string        `json:"id"`
	Kind     string        `json:"kind"`
	Status   string        `json:"status"` // running, done, error
	Stage    string        `json:"stage"`
	Progress string        `json:"progress"`
	Error    string        `json:"error,omitempty"`
	TunnelID string        `json:"tunnel_id,omitempty"`
	Results  []warp.Result `json:"results,omitempty"`
	Started  time.Time     `json:"started"`
	cancel   context.CancelFunc
}

// Manager is the application core.
type Manager struct {
	st  *store.Store
	ctx context.Context

	mu        sync.Mutex
	rt        map[string]*runtime
	events    []Event
	eventsMax int
	jobs      map[string]*Job
	reserved  map[string]bool        // interfaces of tunnels being created
	allocMu   sync.Mutex             // serialises reserveIface
	ops       map[string]*sync.Mutex // per tunnel, see lock

	open openFunc

	kn *ndm // Keenetic firmware integration
}

// New creates a manager.
func New(ctx context.Context, st *store.Store) *Manager {
	return &Manager{st: st, ctx: ctx, rt: map[string]*runtime{}, jobs: map[string]*Job{}, open: openKernel, kn: newNDM(ctx)}
}

// openFunc creates a tunnel's interface and brings its device up.
type openFunc func(ctx context.Context, iface string, cfg *awgconf.Config, fwmark int) (*engine.Device, error)

func openKernel(ctx context.Context, iface string, cfg *awgconf.Config, fwmark int) (*engine.Device, error) {
	tdev, err := engine.CreateKernelTun(iface, mtuOf(cfg), addrsOf(cfg))
	if err != nil {
		return nil, err
	}
	return engine.Open(ctx, iface, tdev, cfg, fwmark, nil, false)
}

// lock serialises operations that start, stop or edit one tunnel. Without it
// two overlapping starts could leave a running device nobody owns.
func (m *Manager) lock(id string) (unlock func()) {
	m.mu.Lock()
	if m.ops == nil {
		m.ops = map[string]*sync.Mutex{}
	}
	l := m.ops[id]
	if l == nil {
		l = &sync.Mutex{}
		m.ops[id] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// Store exposes the store.
func (m *Manager) Store() *store.Store { return m.st }

// ApplyLogSettings applies log limits: the log file size/count and how many
// events the panel keeps in memory.
func (m *Manager) ApplyLogSettings(s store.Settings) {
	logfile.Apply(int64(s.LogMaxKB)<<10, s.LogFiles)
	m.mu.Lock()
	m.eventsMax = s.EventsMax
	if len(m.events) > m.eventsMax {
		m.events = append([]Event(nil), m.events[len(m.events)-m.eventsMax:]...)
	}
	m.mu.Unlock()
}

func (m *Manager) logf(tunnel, level, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if tunnel != "" {
		log.Printf("[%s] %s", tunnel, msg)
	} else {
		log.Print(msg)
	}
	m.mu.Lock()
	max := m.eventsMax
	if max <= 0 {
		max = 300
	}
	m.events = append(m.events, Event{Time: time.Now(), Tunnel: tunnel, Level: level, Msg: msg})
	if len(m.events) > max {
		// copy so the dropped events are freed, not kept alive by the array
		m.events = append([]Event(nil), m.events[len(m.events)-max:]...)
	}
	m.mu.Unlock()
}

// Events returns recent events, newest last.
func (m *Manager) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// StartAll brings up every enabled tunnel.
func (m *Manager) StartAll() {
	m.ndmMigrate()
	for _, t := range m.st.Tunnels() {
		if t.Enabled {
			if err := m.Start(t.ID); err != nil {
				m.logf(t.Name, "error", "запуск: %v", err)
			}
		}
	}
}

// StopAll stops every tunnel (on shutdown).
func (m *Manager) StopAll() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.rt))
	for id := range m.rt {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.stop(id)
	}
	m.ndmFlush()
}

// EffectiveConfig computes the config that runs on the device.
func EffectiveConfig(t *store.Tunnel) (*awgconf.Config, error) {
	switch t.Kind {
	case "warp":
		w := t.Warp
		if w == nil {
			return nil, errors.New("нет данных WARP")
		}
		params := map[string]string{}
		for k, v := range w.Params {
			params[k] = v
		}
		ka := w.Keepalive
		for k, v := range w.Overrides {
			if k == "keepalive" {
				if v != "" {
					ka = v
				}
				continue
			}
			if v == "" {
				delete(params, k)
			} else {
				params[k] = v
			}
		}
		id := warp.Identity{PrivateKey: w.Account.PrivateKey, PeerKey: w.Account.PeerKey, AddrV4: w.Account.AddrV4}
		cfg := warp.BuildConfig(id, w.Endpoint, params, ka, t.MTU)
		cfg.DropServerSide()
		return cfg, cfg.Validate()
	default:
		if t.Config == nil {
			return nil, errors.New("нет конфигурации")
		}
		cfg := t.Config.Clone()
		if t.MTU > 0 {
			cfg.Interface.MTU = t.MTU
		}
		return cfg, cfg.Validate()
	}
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

// Start brings a tunnel up and starts its monitor. If that fails, an enabled
// tunnel is retried in the background until it starts or is stopped.
func (m *Manager) Start(id string) error {
	defer m.lock(id)()
	return m.start(id, 0)
}

// start needs the tunnel's lock. attempt counts the failed tries before it.
func (m *Manager) start(id string, attempt int) error {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return errors.New("туннель не найден")
	}
	m.stop(id)
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return err
	}
	set := m.st.Settings()
	if err := m.ndmPrepare(t, cfg, true); err != nil {
		m.logf(t.Name, "warn", "Keenetic: %v", err)
	}
	ctx, cancel := context.WithCancel(m.ctx)
	dev, err := m.open(ctx, t.Iface, cfg, set.Fwmark)
	if err != nil {
		cancel()
		m.startFailed(t, err, attempt)
		return err
	}
	r := &runtime{dev: dev, cancel: cancel, healCtx: ctx, started: time.Now(), status: "up"}
	m.mu.Lock()
	m.rt[id] = r
	m.mu.Unlock()
	m.logf(t.Name, "info", "поднят интерфейс %s (%s, AWG %s)", t.Iface, endpointOf(cfg), cfg.Version())
	go m.monitor(ctx, id)
	return nil
}

func endpointOf(cfg *awgconf.Config) string {
	if len(cfg.Peers) > 0 {
		return cfg.Peers[0].Endpoint
	}
	return ""
}

// startRetry are the pauses between start attempts; the last one repeats.
var startRetry = []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

// startFailed records a start error and schedules the next attempt: at boot
// the endpoint's name often cannot be resolved until the WAN is up. Needs the
// tunnel's lock; stop cancels the pending attempt.
func (m *Manager) startFailed(t *store.Tunnel, err error, attempt int) {
	ctx, cancel := context.WithCancel(m.ctx)
	r := &runtime{status: "error", err: err.Error(), cancel: cancel}
	if t.Enabled {
		r.err += " (запуск повторится автоматически)"
	}
	m.mu.Lock()
	m.rt[t.ID] = r
	m.mu.Unlock()
	if !t.Enabled {
		cancel()
		return
	}
	pause := startRetry[min(attempt, len(startRetry)-1)]
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		defer m.lock(t.ID)()
		if ctx.Err() != nil { // stopped or started by someone else meanwhile
			return
		}
		_ = m.start(t.ID, attempt+1)
	}()
}

func (m *Manager) stop(id string) {
	m.mu.Lock()
	r := m.rt[id]
	delete(m.rt, id)
	m.mu.Unlock()
	if r == nil {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	if r.dev != nil {
		r.dev.Close()
	}
}

// SetEnabled persists enabled and starts/stops the tunnel.
func (m *Manager) SetEnabled(id string, on bool) error {
	defer m.lock(id)()
	t, ok := m.st.Tunnel(id)
	if !ok {
		return errors.New("туннель не найден")
	}
	t.Enabled = on
	if err := m.st.PutTunnel(t); err != nil {
		return err
	}
	if on {
		return m.start(id, 0)
	}
	m.stop(id)
	m.ndmSetUp(t, false)
	m.logf(t.Name, "info", "туннель остановлен")
	return nil
}

// Delete removes a tunnel.
func (m *Manager) Delete(id string) error {
	defer m.lock(id)()
	t, ok := m.st.Tunnel(id)
	if !ok {
		return errors.New("туннель не найден")
	}
	m.stop(id)
	m.ndmRemove(t)
	m.logf(t.Name, "info", "туннель удалён")
	return m.st.DeleteTunnel(id)
}

// reapply pushes the stored config to a running device without recreating the
// interface (used after edits). Needs the tunnel's lock.
func (m *Manager) reapply(id string) error {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return errors.New("туннель не найден")
	}
	m.mu.Lock()
	r := m.rt[id]
	m.mu.Unlock()
	if r == nil || r.dev == nil {
		if t.Enabled {
			return m.start(id, 0)
		}
		return nil
	}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return err
	}
	if err := r.dev.Apply(m.ctx, cfg, m.st.Settings().Fwmark, nil); err != nil {
		return err
	}
	if addrs := addrsOf(cfg); len(addrs) > 0 {
		_ = engine.SetAddrs(t.Iface, addrs)
	}
	m.mu.Lock()
	r.fails, r.baseline = 0, 0
	m.mu.Unlock()
	return nil
}

// reserveIface picks a free interface name for a new tunnel and holds it
// until release, so tunnels created at the same time don't share one. The
// lowest free number is taken: after deleting opkgtun0 the next tunnel gets
// opkgtun0 again.
func (m *Manager) reserveIface() (iface string, release func()) {
	m.allocMu.Lock()
	defer m.allocMu.Unlock()
	iface = m.nextIface()
	m.mu.Lock()
	if m.reserved == nil {
		m.reserved = map[string]bool{}
	}
	m.reserved[iface] = true
	m.mu.Unlock()
	return iface, func() {
		m.mu.Lock()
		delete(m.reserved, iface)
		m.mu.Unlock()
	}
}

func (m *Manager) reservedIfaces() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]bool, len(m.reserved))
	for k := range m.reserved {
		out[k] = true
	}
	return out
}

// nextIface returns a free interface name: opkgtunN provided by the Keenetic
// firmware when the integration is on, else awgN.
func (m *Manager) nextIface() string {
	if m.ndmOn() {
		if dev, err := m.ndmAlloc(nil); err == nil {
			return dev
		} else {
			m.logf("", "warn", "Keenetic: %v; интерфейс будет без регистрации", err)
		}
	}
	used := m.reservedIfaces()
	for _, t := range m.st.Tunnels() {
		used[t.Iface] = true
	}
	for i := 0; ; i++ {
		n := fmt.Sprintf("awg%d", i)
		if used[n] {
			continue
		}
		if _, err := net.InterfaceByName(n); err == nil {
			continue
		}
		return n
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
			Account:   warp.Account{PrivateKey: cfg.Interface.PrivateKey, PeerKey: warp.PeerPublicKey, AddrV4: addr, Created: time.Now()},
			Profile:   "imported",
			Params:    cfg.Interface.AWG,
			Keepalive: cfg.Peers[0].PersistentKeepalive,
			Endpoint:  cfg.Peers[0].Endpoint,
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
	if err := m.st.PutTunnel(t); err != nil {
		return nil, warns, err
	}
	m.logf(t.Name, "info", "импортирован конфиг (%s, AWG %s)", t.Kind, cfg.Version())
	if err := m.Start(t.ID); err != nil {
		return t, warns, fmt.Errorf("сохранён, но не запустился: %w", err)
	}
	return t, warns, nil
}

// TunnelView is the UI representation of a tunnel.
type TunnelView struct {
	*store.Tunnel
	Status    string             `json:"status"`
	Error     string             `json:"error,omitempty"`
	HealStage string             `json:"heal_stage,omitempty"`
	Peers     []engine.PeerStats `json:"peers,omitempty"`
	Samples   []Sample           `json:"samples,omitempty"`
	Baseline  float64            `json:"baseline"`
	Fails     int                `json:"fails"`
	Version   string             `json:"version"`
	Effective map[string]string  `json:"effective,omitempty"`
	Mask      string             `json:"mask,omitempty"` // SNI of a QUIC I1, if any
	Uptime    float64            `json:"uptime"`
	NDM       string             `json:"ndm,omitempty"`     // Keenetic interface (OpkgTunN), if registered
	DNSEff    []string           `json:"dns_eff,omitempty"` // resolvers bound to it
}

// withMask returns a copy of params with the I1 disguise taken from src (a
// scanned candidate's params): i1, plus i2 when it is the second ICE check
// of a WebRTC mask.
func withMask(params, src map[string]string) map[string]string {
	out := make(map[string]string, len(params)+2)
	for k, v := range params {
		out[k] = v
	}
	out["i1"] = src["i1"]
	if warp.MaskKind(src["i1"]) == warp.MaskWebRTC && warp.MaskKind(src["i2"]) == warp.MaskWebRTC {
		out["i2"] = src["i2"]
	} else if warp.MaskKind(out["i2"]) == warp.MaskWebRTC {
		delete(out, "i2")
	}
	return out
}

func maskNote(sni string) string {
	if sni == "" {
		return ""
	}
	return ", маска " + sni
}

// Views returns UI views (private keys are stripped).
func (m *Manager) Views() []TunnelView {
	ts := m.st.Tunnels()
	sort.Slice(ts, func(i, j int) bool { return ts[i].Iface < ts[j].Iface })
	out := make([]TunnelView, 0, len(ts))
	for _, t := range ts {
		v := TunnelView{Tunnel: t, Status: "down"}
		if cfg, err := EffectiveConfig(t); err == nil {
			v.Version = cfg.Version()
			v.Effective = cfg.Interface.AWG
			v.Mask = warp.MaskLabel(cfg.Interface.AWG["i1"])
			v.DNSEff = DNSOf(t, cfg)
		}
		if m.ndmOn() {
			v.NDM = keenetic.RecOf(t.Iface)
		}
		m.mu.Lock()
		r := m.rt[t.ID]
		if r != nil {
			v.Status, v.Error, v.HealStage = r.status, r.err, r.healStage
			v.Samples = append([]Sample(nil), r.samples...)
			v.Baseline, v.Fails = r.baseline, r.fails
			if !r.started.IsZero() {
				v.Uptime = time.Since(r.started).Seconds()
			}
		}
		m.mu.Unlock()
		if r != nil && r.dev != nil {
			v.Peers, _ = r.dev.Stats()
		}
		// strip secrets
		if v.Config != nil {
			c := v.Config.Clone()
			c.Interface.PrivateKey = ""
			for i := range c.Peers {
				c.Peers[i].PresharedKey = ""
			}
			v.Config = c
		}
		if v.Warp != nil {
			w := *v.Warp
			w.Account.PrivateKey, w.Account.Token = "", ""
			v.Warp = &w
		}
		out = append(out, v)
	}
	return out
}

// ExportConf returns the effective .conf of a tunnel.
func (m *Manager) ExportConf(id string) (string, error) {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return "", errors.New("туннель не найден")
	}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return "", err
	}
	return cfg.Render(), nil
}

// Jobs returns active and recent jobs.
func (m *Manager) Jobs() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Job
	for _, j := range m.jobs {
		c := *j
		c.Results = nil
		if len(j.Results) > 0 {
			n := len(j.Results)
			if n > 30 {
				n = 30
			}
			c.Results = append([]warp.Result(nil), j.Results[:n]...)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

func (m *Manager) newJob(kind string) (*Job, context.Context) {
	ctx, cancel := context.WithCancel(m.ctx)
	j := &Job{ID: newID(), Kind: kind, Status: "running", Started: time.Now(), cancel: cancel}
	m.mu.Lock()
	m.jobs[j.ID] = j
	// drop old finished jobs
	for id, x := range m.jobs {
		if x.Status != "running" && time.Since(x.Started) > time.Hour {
			delete(m.jobs, id)
		}
	}
	m.mu.Unlock()
	return j, ctx
}

func (m *Manager) jobUpdate(j *Job, fn func(j *Job)) {
	m.mu.Lock()
	fn(j)
	m.mu.Unlock()
}

// CancelJob stops a running job.
func (m *Manager) CancelJob(id string) {
	m.mu.Lock()
	j := m.jobs[id]
	m.mu.Unlock()
	if j != nil && j.cancel != nil {
		j.cancel()
	}
}
