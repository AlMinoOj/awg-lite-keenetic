package manager

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/health"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

const portTries = 5 // local ports to try before giving up on an endpoint

// work is an attempt to get the tunnel connected: the first handshake after a
// start, or a healing. A session has at most one. It ends early when the
// session stops or the connection is edited, because then it would be fixing
// something that no longer exists.
type work struct {
	ctx    context.Context
	cancel context.CancelFunc
	heal   bool
	edited bool // cancelled by an edit
}

// begin starts a work on s, or returns nil if a healing is running or the
// session is over. A healing replaces the search for the first handshake.
func (r *runner) begin(s *session, heal bool) *work {
	var w *work
	r.with(s, func() {
		if s.dev == nil || s.work != nil && s.work.heal {
			return
		}
		if s.work != nil {
			s.work.cancel()
		}
		w = &work{heal: heal}
		w.ctx, w.cancel = context.WithCancel(s.ctx)
		s.work = w
		if heal {
			s.status = "healing"
		}
	})
	return w
}

// during runs fn while w is still the session's current work.
func (r *runner) during(s *session, w *work, fn func()) {
	r.with(s, func() {
		if s.work == w {
			fn()
		}
	})
}

// interrupt cancels the current work, if any: the connection it was fixing
// has just been edited.
func (r *runner) interrupt() {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.cur
	if s == nil || s.work == nil {
		return
	}
	s.work.cancel()
	s.work.edited = true
	if s.work.heal {
		s.status, s.stage, s.err = connecting, "", ""
	}
	s.work = nil
}

// watch gets the tunnel connected and then checks it periodically.
func (r *runner) watch(s *session) {
	for r.connect(s) {
		// the connection was edited meanwhile: give the new one its chance
	}
	for s.ctx.Err() == nil {
		set := r.m.st.Settings()
		r.check(s, set)
		select {
		case <-time.After(time.Duration(set.IntervalSec) * time.Second):
		case <-s.ctx.Done():
		}
	}
}

// connect gives a freshly started tunnel a few local ports to find a working
// 5-tuple before the checks begin. It returns true if an edit cut it short.
func (r *runner) connect(s *session) (again bool) {
	w := r.begin(s, false)
	if w == nil {
		return false
	}
	defer w.cancel()
	if !waitHandshake(w.ctx, s.dev, time.Time{}, r.m.time.grace) && w.ctx.Err() == nil {
		n, ok := r.tryPorts(s, w, "")
		if t, found := r.m.st.Tunnel(r.id); !found {
			return false
		} else if ok {
			r.m.logf(t.Name, "info", "рукопожатие получено, помогло: %s", portNote(n))
		} else if w.ctx.Err() == nil {
			r.m.logf(t.Name, "warn", "нет рукопожатия, не помогло: %s", portNote(n))
		}
	}
	r.with(s, func() {
		again = w.edited
		if s.work == w {
			s.work = nil
		}
	})
	return again
}

// check measures the tunnel once and heals it when it is due.
func (r *runner) check(s *session, set store.Settings) {
	t, ok := r.m.st.Tunnel(r.id)
	if !ok {
		return
	}
	idle, edits := true, 0
	r.with(s, func() {
		idle, edits = s.work == nil && r.paused == 0, s.edits
		if idle && !t.Monitor {
			s.status, s.err = connecting, "" // not judged any more, see fill
		}
	})
	if !idle || !t.Monitor {
		return
	}
	path, err := pathOf(t, set)
	if err != nil {
		return
	}
	age, never := s.handshakeAge(s.dev.LastHandshake(), time.Now())
	m := r.m.probe.Measure(s.ctx, path)
	if s.ctx.Err() != nil {
		return
	}
	m.HandshakeAge, m.NoHandshake = age, never

	var v health.Verdict
	r.with(s, func() {
		if s.work != nil || s.edits != edits || r.paused > 0 { // this is about something else
			return
		}
		v = s.health.Observe(m, limitsOf(set))
		if v.Bad {
			s.status = "degraded"
			if v.Worse {
				s.err = "" // the advice about slow connections no longer applies
			}
		} else {
			s.status, s.err, s.waits = "up", "", false // it came back by itself
		}
	})
	if v.Degraded {
		r.m.logf(t.Name, "warn", "деградация: %s", v.Reason)
	}
	if !v.Bad {
		r.m.learnOnline(s.ctx)
	}
	if v.HealDue && t.AutoHeal {
		r.treat(s, t, v.Reason)
	}
}

// treat decides what to do about a broken tunnel. While the provider is down
// there is nothing to do. When it is back, the tunnel is first started again
// as it is, and only if that does not help, healed.
func (r *runner) treat(s *session, t *store.Tunnel, reason string) {
	down, waited := r.m.offline(s.ctx), false
	r.with(s, func() { waited, s.waits = s.waits, down })
	switch {
	case down:
		if !waited {
			r.m.logf(t.Name, "info", "ожидание сети")
		}
		return
	case waited && r.resume(s, t):
		return
	}
	if w := r.begin(s, true); w != nil {
		r.heal(s, w, reason)
	}
}

// resume connects the tunnel anew without changing anything. It returns true
// if nothing more has to be done: it works, or it was edited or stopped.
func (r *runner) resume(s *session, t *store.Tunnel) bool {
	w := r.begin(s, false)
	if w == nil {
		return true
	}
	defer w.cancel()
	r.during(s, w, func() { s.status, s.err = connecting, "" })
	works := false
	if cfg, err := EffectiveConfig(t); err == nil {
		eps, err := r.m.net.resolve(w.ctx, cfg)
		if err != nil {
			eps = currentEndpoints(s.dev, cfg)
		}
		since := time.Now()
		if r.redial(s, w, cfg, eps, false) == nil && waitHandshake(w.ctx, s.dev, since, r.m.time.grace) {
			set := r.m.st.Settings()
			if path, err := pathOf(t, set); err == nil {
				works = r.m.probe.Try(w.ctx, path, limitsOf(set)).Works
			}
		}
	}
	over := w.ctx.Err() != nil
	r.during(s, w, func() {
		s.work = nil
		s.status = "degraded"
		if works {
			s.status = "up"
		}
	})
	if works {
		r.m.logf(t.Name, "info", "сеть появилась, туннель подключён")
	}
	return works || over
}

// handshakeAge returns how long ago the last handshake was, or, if there was
// none, how long the tunnel has been running. The library tells the time of day
// of the handshake, and routers without a battery set their clock some time
// after booting: a jump would make a fresh handshake look years old. So the
// age is kept within what the monotonic clock says: the handshake happened
// between the look that first saw it and the one before.
func (s *session) handshakeAge(hs, now time.Time) (age time.Duration, never bool) {
	before := s.looked
	if before.IsZero() {
		before = s.started
	}
	s.looked = now
	if hs.IsZero() {
		return now.Sub(s.started), true
	}
	if !hs.Equal(s.hs) {
		s.hs, s.hsSeen, s.hsBefore = hs, now, before
	}
	return min(max(now.Sub(hs), now.Sub(s.hsSeen)), now.Sub(s.hsBefore)), false
}

var errNotHealed = errors.New("самолечение не нашло рабочей замены, повтор позже")

// heal replaces a bad connection and records how that went.
func (r *runner) heal(s *session, w *work, reason string) {
	defer w.cancel()
	err := errNotHealed
	if t, found := r.m.st.Tunnel(r.id); found {
		r.m.logf(t.Name, "warn", "самолечение: %s", reason)
		err = r.repair(s, w, t)
	}
	r.during(s, w, func() {
		s.work, s.stage = nil, ""
		o := health.Replaced
		s.status, s.err = "up", ""
		if err != nil {
			o = health.NothingFound
			if errors.Is(err, warp.ErrOnlySlow) {
				o = health.NothingFaster
			}
			s.status, s.err = "degraded", err.Error()
		}
		s.health.Healed(o, time.Now())
	})
}

// repair tries new local ports on the same endpoint (which also resolves its
// name again) and then, for WARP, searches for another connection.
func (r *runner) repair(s *session, w *work, t *store.Tunnel) error {
	m, set := r.m, r.m.st.Settings()
	n, ok := r.tryPorts(s, w, "смена локального порта")
	if w.ctx.Err() != nil {
		return errNotHealed
	}
	var now health.Trial // what the tunnel has with the old endpoint
	if path, err := pathOf(t, set); ok && err == nil {
		now = m.probe.Try(w.ctx, path, limitsOf(set))
	}
	if now.Good() {
		m.logf(t.Name, "info", "восстановлено, помогло: %s", portNote(n))
		return nil
	}
	if w.ctx.Err() != nil {
		return errNotHealed
	}
	if t.Kind != "warp" || t.Warp == nil {
		m.logf(t.Name, "warn", "не помогло: %s", portNote(n))
		return errNotHealed
	}

	r.setStage(s, w, "поиск эндпоинта")
	q := newSearch(w.ctx, set, m.probe, m.logTo(t.Name))
	q.Account, q.Recipe = &t.Warp.Account, t.Warp.Recipe
	q.Current, q.Good = t.Warp.Endpoint, t.Warp.GoodEndpoints
	q.NoSlow = now.Works // slow is better than nothing, but not than slow
	q.Stage = func(stage string, p warp.Progress) {
		if p.Total > 0 {
			stage += ": " + p.String()
		}
		r.setStage(s, w, stage)
	}
	f, err := m.find.Find(w.ctx, q)
	if err != nil {
		if w.ctx.Err() == nil {
			m.logf(t.Name, "error", "самолечение не удалось: %v", err)
		}
		if errors.Is(err, warp.ErrOnlySlow) {
			return err // the user can do something about it
		}
		return errNotHealed
	}
	since := time.Now()
	if err := r.adopt(s, w, f); err != nil {
		if w.ctx.Err() == nil {
			m.logf(t.Name, "error", "%s: %v", f.Why, err)
		}
		return errNotHealed
	}
	m.logf(t.Name, "info", "%s: %s", f.Why, f)
	if waitHandshake(w.ctx, s.dev, since, m.time.port) {
		return nil
	}
	n, ok = r.tryPorts(s, w, "новый эндпоинт, смена локального порта")
	if ok {
		m.logf(t.Name, "info", "рукопожатие с новым эндпоинтом, помогло: %s", portNote(n))
	} else if w.ctx.Err() == nil {
		m.logf(t.Name, "warn", "новый эндпоинт не отвечает, не помогло: %s", portNote(n))
	}
	if !ok {
		return errNotHealed
	}
	return nil
}

// adopt saves a found connection and switches the running device to it.
func (r *runner) adopt(s *session, w *work, f *warp.Found) error {
	r.op.Lock()
	defer r.op.Unlock()
	if err := w.ctx.Err(); err != nil {
		return err
	}
	t, ok := r.m.st.Tunnel(r.id)
	if !ok || t.Warp == nil {
		return errNoTunnel
	}
	t.Warp = &store.WarpInfo{Account: *f.Account, Recipe: f.Recipe, Endpoint: f.Endpoint, GoodEndpoints: f.Good}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return err
	}
	eps, err := r.resolve(cfg) // a lookup only if the user gave a name
	if err != nil {
		return err
	}
	if err := r.m.st.PutTunnel(t); err != nil {
		return err
	}
	return r.push(s, t, cfg, eps)
}

func (r *runner) setStage(s *session, w *work, stage string) {
	r.during(s, w, func() { s.stage = stage })
}

// tryPorts moves the tunnel to new local ports until a handshake completes:
// one stuck 5-tuple is often enough to break a working endpoint. It returns
// how many ports were tried. A port fixed in the config is left alone: the
// tunnel only reconnects, and the count is 0. stage labels the progress.
func (r *runner) tryPorts(s *session, w *work, stage string) (n int, ok bool) {
	t, found := r.m.st.Tunnel(r.id)
	if !found {
		return 0, false
	}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return 0, false
	}
	// this may take many seconds without DNS, so not while holding op
	eps, err := r.m.net.resolve(w.ctx, cfg)
	if w.ctx.Err() != nil {
		return 0, false
	}
	if err != nil {
		// DNS may go through this very tunnel: a new port can still revive it
		r.m.logf(t.Name, "warn", "%v; используется прежний адрес", err)
		eps = currentEndpoints(s.dev, cfg)
	}
	tries, fixed := portTries, cfg.Interface.ListenPort != 0
	if fixed {
		tries = 1
	}
	for i := 1; i <= tries; i++ {
		switch {
		case stage != "" && fixed:
			r.setStage(s, w, "переподключение")
		case stage != "":
			r.setStage(s, w, fmt.Sprintf("%s: %d/%d", stage, i, tries))
		}
		since := time.Now()
		if err := r.redial(s, w, cfg, eps, !fixed); err != nil {
			if w.ctx.Err() == nil {
				r.m.logf(t.Name, "warn", "переподключение: %v", err)
			}
			return n, false
		}
		if !fixed {
			n = i
		}
		if ok = waitHandshake(w.ctx, s.dev, since, r.m.time.port); ok || w.ctx.Err() != nil {
			return n, ok
		}
	}
	return n, false
}

// redial re-applies the peers so that a handshake starts at once, from a new
// random local port if move is set.
func (r *runner) redial(s *session, w *work, cfg *awgconf.Config, eps map[int]string, move bool) error {
	r.op.Lock()
	defer r.op.Unlock()
	if err := w.ctx.Err(); err != nil { // stopped or edited: cfg is out of date
		return err
	}
	if move {
		if err := s.dev.Rebind(); err != nil {
			return err
		}
	}
	return s.dev.Apply(cfg, r.m.st.Settings().Mark(), eps)
}

// currentEndpoints returns the peer addresses the device uses now.
func currentEndpoints(dev device, cfg *awgconf.Config) map[int]string {
	eps := map[int]string{}
	st, _ := dev.Stats()
	for i, p := range cfg.Peers {
		for _, x := range st {
			if x.PublicKey == p.PublicKey {
				eps[i] = x.Endpoint
			}
		}
	}
	return eps
}

// portNote says how a reconnect was done.
func portNote(n int) string {
	if n == 0 {
		return "переподключение без смены порта"
	}
	return fmt.Sprintf("смена локального порта (%d)", n)
}

// waitHandshake waits for a handshake newer than since.
func waitHandshake(ctx context.Context, dev device, since time.Time, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if dev.LastHandshake().After(since) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
}

func limitsOf(set store.Settings) health.Limits {
	return health.Limits{
		Loss:         float64(set.LossMaxPct) / 100,
		RTT:          float64(set.RTTMaxMs),
		RTTFactor:    set.RTTFactor,
		HandshakeAge: time.Duration(set.HandshakeMaxSec) * time.Second,
		Fails:        set.FailCount,
		Cooldown:     time.Duration(set.CooldownSec) * time.Second,
	}
}

func pathOf(t *store.Tunnel, set store.Settings) (health.Path, error) {
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return health.Path{}, err
	}
	var src netip.Addr
	if a := addrsOf(cfg); len(a) > 0 {
		src = a[0].Addr()
	}
	return health.Path{Iface: t.Iface, Src: src, Target: set.ProbeTarget, Count: set.ProbeCount}, nil
}
