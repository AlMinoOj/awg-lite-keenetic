package manager

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/health"
	"awg-lite/internal/keenetic"
	"awg-lite/internal/store"
)

// device is a running tunnel as its runner sees it: *engine.Device, or a
// scripted one in tests.
type device interface {
	LastHandshake() time.Time
	Stats() ([]engine.PeerStats, error)
	// Apply replaces the config; endpoints are the resolved peer addresses.
	Apply(ctx context.Context, cfg *awgconf.Config, fwmark uint32, endpoints map[int]string) error
	// Rebind moves the device to a new random local port.
	Rebind() error
	Close()
}

// network is everything the manager does to the router's network, apart from
// pings and WARP searches. Tests replace it.
type network struct {
	// open creates a tunnel's interface and brings its device up.
	open func(ctx context.Context, iface string, cfg *awgconf.Config, fwmark uint32) (device, error)
	// resolve looks up the peer endpoints. It may take many seconds.
	resolve  func(ctx context.Context, cfg *awgconf.Config) (map[int]string, error)
	setAddrs func(iface string, addrs []netip.Prefix) error
	exists   func(iface string) bool
}

var routerNetwork = network{open: openKernel, resolve: engine.ResolveEndpoints, setAddrs: engine.SetAddrs, exists: engine.InterfaceExists}

func openKernel(ctx context.Context, iface string, cfg *awgconf.Config, fwmark uint32) (device, error) {
	tdev, err := engine.CreateKernelTun(iface, mtuOf(cfg), addrsOf(cfg))
	if err != nil {
		return nil, err
	}
	dev, err := engine.Open(ctx, iface, tdev, cfg, fwmark, nil, false)
	if err != nil {
		return nil, err
	}
	return dev, nil
}

// timing holds the waits that tests shorten.
type timing struct {
	grace time.Duration   // for the first handshake before ports are tried
	port  time.Duration   // for a handshake from a new local port
	retry []time.Duration // pauses between start attempts; the last one repeats
}

var defaultTiming = timing{
	grace: 6 * time.Second,
	port:  6 * time.Second,
	retry: []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute},
}

// runner owns one tunnel: its device, its status and everything that happens
// to it. The exported methods are commands; they run one at a time, so no two
// of them can meet halfway. Watching and healing run in the background and
// take the same turn whenever they touch the device or the stored tunnel.
type runner struct {
	m  *Manager
	id string

	// op is held while a command runs. Never wait for a background activity
	// while holding it: cancel it instead, it checks its context after
	// getting op.
	op sync.Mutex

	mu  sync.Mutex // guards cur and the fields of the session it points to
	cur *session   // nil: stopped
}

// session is one run of a tunnel, from a start to the next stop.
type session struct {
	dev     device // nil: the start failed
	ctx     context.Context
	cancel  context.CancelFunc
	started time.Time

	status string // up, degraded, healing, error
	err    string
	stage  string // of the current healing
	health health.Health
	work   *work
	edits  int // how many times the connection was replaced

	stale bool // guarded by op: the device refused the stored config
}

// Start brings the tunnel up.
func (r *runner) Start() error {
	r.op.Lock()
	defer r.op.Unlock()
	return r.start(0)
}

// StartFirst is the start at boot: only if the tunnel is enabled and nobody
// has started it yet.
func (r *runner) StartFirst() error {
	r.op.Lock()
	defer r.op.Unlock()
	t, ok := r.m.st.Tunnel(r.id)
	if !ok || !t.Enabled || r.session() != nil || r.m.ctx.Err() != nil {
		return nil
	}
	return r.start(0)
}

// Restart recreates the interface.
func (r *runner) Restart() error {
	r.op.Lock()
	defer r.op.Unlock()
	t, ok := r.m.st.Tunnel(r.id)
	if !ok {
		return errNoTunnel
	}
	if !t.Enabled {
		return errors.New("туннель выключен, сначала включите его")
	}
	return r.start(0)
}

// Stop takes the tunnel down until the next start.
func (r *runner) Stop() {
	r.op.Lock()
	defer r.op.Unlock()
	r.stop()
}

// SetEnabled remembers whether the tunnel should run, and starts or stops it.
func (r *runner) SetEnabled(on bool) error {
	r.op.Lock()
	defer r.op.Unlock()
	t, ok := r.m.st.Tunnel(r.id)
	if !ok {
		return errNoTunnel
	}
	t.Enabled = on
	if err := r.m.st.PutTunnel(t); err != nil {
		return err
	}
	if on {
		return r.start(0)
	}
	r.stop()
	if err := r.m.kn.Down(r.m.ctx, t.Iface); err != nil {
		r.m.logf(t.Name, "warn", "Keenetic: %v", err)
	}
	r.m.logf(t.Name, "info", "туннель остановлен")
	return nil
}

// Delete stops the tunnel and forgets it.
func (r *runner) Delete() error {
	r.op.Lock()
	defer r.op.Unlock()
	t, ok := r.m.st.Tunnel(r.id)
	if !ok {
		return errNoTunnel
	}
	r.stop()
	if removed, err := r.m.kn.Remove(r.m.ctx, t.Iface); err != nil {
		r.m.logf(t.Name, "warn", "Keenetic: %v", err)
	} else if removed {
		r.m.logf(t.Name, "info", "интерфейс %s удалён из Keenetic", t.Iface)
	}
	r.m.logf(t.Name, "info", "туннель удалён")
	return r.m.st.DeleteTunnel(r.id)
}

// Update edits the tunnel and reconnects it if its connection changed.
func (r *runner) Update(p TunnelPatch) ([]string, error) {
	r.op.Lock()
	defer r.op.Unlock()
	t, ok := r.m.st.Tunnel(r.id)
	if !ok {
		return nil, errNoTunnel
	}
	ch, warns, err := p.apply(t, r.m.st.Settings().MaskDomains)
	if err != nil {
		return warns, err
	}
	cfg, cfgErr := EffectiveConfig(t)
	if s := r.session(); cfgErr == nil && s != nil && s.stale {
		ch.wire, ch.search = true, true // saved before, but never reached the device
	}
	var eps map[int]string
	if ch.wire { // nothing is saved that the device could not be given
		if eps, err = r.m.net.resolve(r.m.ctx, cfg); err != nil {
			return warns, fmt.Errorf("%w; изменения не сохранены", err)
		}
	}
	if err := r.m.st.PutTunnel(t); err != nil {
		return warns, err
	}
	if ch.search {
		r.interrupt()
	}
	if ch.wire {
		if err := r.reconnect(t, cfg, eps); err != nil {
			return warns, err
		}
		r.m.logf(t.Name, "info", "настройки применены")
	}
	if ch.firmware && cfgErr == nil {
		s := r.session()
		if err := r.m.kn.Update(r.m.ctx, recordOf(t, cfg), s != nil && s.dev != nil); err != nil {
			warns = append(warns, "Keenetic: "+err.Error())
		}
	}
	return warns, nil
}

// Heal looks for a replacement connection now.
func (r *runner) Heal() error {
	s := r.session()
	if s == nil || s.dev == nil {
		return errors.New("туннель не запущен")
	}
	w := r.begin(s, true)
	if w == nil {
		return errors.New("самолечение уже идёт")
	}
	go r.heal(s, w, "ручной запуск")
	return nil
}

// fill adds the live state to a view.
func (r *runner) fill(v *TunnelView) {
	r.mu.Lock()
	s := r.cur
	if s == nil {
		r.mu.Unlock()
		if v.Enabled {
			v.Status = "starting" // its turn at boot has not come yet
		}
		return
	}
	v.Status, v.Error, v.HealStage = s.status, s.err, s.stage
	v.Samples, v.Baseline, v.Fails = s.health.History()
	r.mu.Unlock()
	if s.dev != nil {
		v.Uptime = time.Since(s.started).Seconds()
		v.Peers, _ = s.dev.Stats()
	}
}

func (r *runner) session() *session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur
}

// with runs fn on the state of s, unless the tunnel has been stopped or
// restarted since: a late result must not touch the next session.
func (r *runner) with(s *session, fn func()) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != s {
		return false
	}
	fn()
	return true
}

func (r *runner) setSession(s *session) {
	r.mu.Lock()
	r.cur = s
	r.mu.Unlock()
}

// start needs op. attempt counts the failed tries before it.
func (r *runner) start(attempt int) error {
	m := r.m
	t, ok := m.st.Tunnel(r.id)
	if !ok {
		return errNoTunnel
	}
	r.stop()
	s := &session{started: time.Now(), status: "up"}
	s.ctx, s.cancel = context.WithCancel(m.ctx)
	cfg, err := EffectiveConfig(t)
	if err != nil { // another attempt would not help
		s.cancel()
		s.status, s.err = "error", err.Error()
		r.setSession(s)
		return err
	}
	err = m.kn.Up(m.ctx, recordOf(t, cfg))
	if err != nil && !errors.Is(err, keenetic.ErrForeign) {
		m.logf(t.Name, "warn", "Keenetic: %v", err)
		err = nil
	}
	if err == nil { // else the device is somebody else's, do not touch it
		s.dev, err = m.net.open(s.ctx, t.Iface, cfg, m.st.Settings().Mark())
	}
	if err != nil {
		s.dev = nil
		s.status, s.err = "error", err.Error()
		if t.Enabled {
			s.err += " (запуск повторится автоматически)"
			go r.retry(s, attempt)
		}
		r.setSession(s)
		return err
	}
	s.started = time.Now()
	r.setSession(s)
	m.logf(t.Name, "info", "поднят интерфейс %s (%s, AWG %s)", t.Iface, endpointOf(cfg), cfg.Version())
	go r.watch(s)
	return nil
}

// retry repeats a failed start: at boot the endpoint's name often cannot be
// resolved until the WAN is up. Stopping the session cancels it.
func (r *runner) retry(s *session, attempt int) {
	pauses := r.m.time.retry
	select {
	case <-s.ctx.Done():
		return
	case <-time.After(pauses[min(attempt, len(pauses)-1)]):
	}
	r.op.Lock()
	defer r.op.Unlock()
	if s.ctx.Err() == nil {
		_ = r.start(attempt + 1)
	}
}

// stop needs op.
func (r *runner) stop() {
	s := r.session()
	if s == nil {
		return
	}
	r.setSession(nil)
	s.cancel()
	if s.dev != nil {
		s.dev.Close()
	}
}

// reconnect puts an edited config on the running device without recreating
// the interface. It needs op.
func (r *runner) reconnect(t *store.Tunnel, cfg *awgconf.Config, eps map[int]string) error {
	s := r.session()
	if s == nil || s.dev == nil {
		if t.Enabled {
			return r.start(0)
		}
		return nil
	}
	if err := r.push(s.ctx, s, t, cfg, eps); err != nil {
		return err
	}
	r.with(s, func() { s.status, s.err = "up", "" })
	return nil
}

// push configures the device of s. It needs op.
func (r *runner) push(ctx context.Context, s *session, t *store.Tunnel, cfg *awgconf.Config, eps map[int]string) error {
	err := s.dev.Apply(ctx, cfg, r.m.st.Settings().Mark(), eps)
	if s.stale = err != nil; s.stale {
		return err
	}
	r.with(s, func() {
		s.edits++
		s.health.Reset()
	})
	if addrs := addrsOf(cfg); len(addrs) > 0 {
		if err := r.m.net.setAddrs(t.Iface, addrs); err != nil {
			r.m.logf(t.Name, "warn", "адрес %s: %v", t.Iface, err)
		}
	}
	return nil
}
