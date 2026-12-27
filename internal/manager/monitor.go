package manager

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"awg-lite/internal/engine"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

const maxSamples = 90

// monitor periodically probes a running tunnel and triggers healing.
func (m *Manager) monitor(ctx context.Context, id string) {
	// let the first handshake happen (rotating the local port if needed)
	m.startupHandshake(ctx, id)
	if ctx.Err() != nil {
		return
	}
	for {
		set := m.st.Settings()
		m.checkOnce(ctx, id, set)
		select {
		case <-time.After(time.Duration(set.IntervalSec) * time.Second):
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) checkOnce(ctx context.Context, id string, set store.Settings) {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return
	}
	m.mu.Lock()
	r := m.rt[id]
	m.mu.Unlock()
	if r == nil || r.dev == nil {
		return
	}
	if !t.Monitor {
		m.mu.Lock()
		if !r.healing {
			r.status = "up"
		}
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	healing := r.healing
	m.mu.Unlock()
	if healing {
		return
	}

	s := Sample{Time: time.Now()}
	hs := r.dev.LastHandshake()
	if hs.IsZero() {
		s.HSAge = time.Since(r.started).Seconds()
	} else {
		s.HSAge = time.Since(hs).Seconds()
	}

	var reasons []string
	cfg, err := EffectiveConfig(t)
	var src netip.Addr
	if err == nil {
		if a := addrsOf(cfg); len(a) > 0 {
			src = a[0].Addr()
		}
	}
	target, perr := netip.ParseAddr(set.ProbeTarget)
	if perr != nil {
		ips, err := engine.LookupIPv4(ctx, set.ProbeTarget)
		if err == nil {
			target = ips[0]
		} else {
			target = netip.MustParseAddr("1.1.1.1")
		}
	}
	pr, err := engine.PingVia(ctx, t.Iface, src, target, set.ProbeCount, 200*time.Millisecond, 1500*time.Millisecond)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		reasons = append(reasons, "ping: "+err.Error())
		s.Loss = 1
	} else {
		s.Loss = pr.Loss()
		s.RTT = float64(pr.AvgRTT().Microseconds()) / 1000
	}

	m.mu.Lock()
	base := r.baseline
	m.mu.Unlock()
	if s.Loss*100 > float64(set.LossMaxPct) {
		reasons = append(reasons, fmt.Sprintf("потери %.0f%%", s.Loss*100))
	}
	if s.RTT > float64(set.RTTMaxMs) {
		reasons = append(reasons, fmt.Sprintf("RTT %.0f мс > %d", s.RTT, set.RTTMaxMs))
	} else if base > 0 && s.RTT > base*set.RTTFactor && s.RTT > 50 {
		reasons = append(reasons, fmt.Sprintf("RTT %.0f мс > %.1f× базового %.0f", s.RTT, set.RTTFactor, base))
	}
	if s.HSAge > float64(set.HandshakeMaxSec) {
		if hs.IsZero() {
			reasons = append(reasons, "рукопожатия не было")
		} else {
			reasons = append(reasons, fmt.Sprintf("рукопожатие %.0f с назад", s.HSAge))
		}
	}
	s.Bad = len(reasons) > 0
	s.Reason = strings.Join(reasons, "; ")

	m.mu.Lock()
	r.samples = append(r.samples, s)
	if len(r.samples) > maxSamples {
		r.samples = r.samples[len(r.samples)-maxSamples:]
	}
	if s.Bad {
		r.fails++
		r.status = "degraded"
	} else {
		r.fails = 0
		r.status = "up"
		r.err = ""
		if r.baseline == 0 {
			r.baseline = s.RTT
		} else {
			r.baseline = 0.9*r.baseline + 0.1*s.RTT
		}
	}
	fails := r.fails
	cooldown := time.Duration(set.CooldownSec)*time.Second + r.backoff
	sinceHeal := time.Since(r.lastHeal)
	m.mu.Unlock()

	if !s.Bad || fails < set.FailCount {
		return
	}
	if fails == set.FailCount {
		m.logf(t.Name, "warn", "деградация: %s", s.Reason)
	}
	if !t.AutoHeal {
		return
	}
	if sinceHeal < cooldown {
		return
	}
	m.heal(ctx, id, s.Reason)
}

// Heal starts healing manually.
func (m *Manager) Heal(id string) error {
	m.mu.Lock()
	r := m.rt[id]
	m.mu.Unlock()
	if r == nil || r.dev == nil {
		return errors.New("туннель не запущен")
	}
	if r.healing {
		return errors.New("самолечение уже идёт")
	}
	go m.heal(r.healCtx, id, "ручной запуск")
	return nil
}

func (m *Manager) setStage(id, stage string) {
	m.mu.Lock()
	if r := m.rt[id]; r != nil {
		r.healStage = stage
	}
	m.mu.Unlock()
}

// heal replaces a bad connection. WARP: new endpoint → other profiles →
// re-registration. Imported: re-resolve and re-apply the endpoint.
func (m *Manager) heal(ctx context.Context, id, reason string) {
	m.mu.Lock()
	r := m.rt[id]
	if r == nil || r.healing {
		m.mu.Unlock()
		return
	}
	r.healing = true
	r.status = "healing"
	m.mu.Unlock()

	t, _ := m.st.Tunnel(id)
	ok := false
	defer func() {
		m.mu.Lock()
		r.healing = false
		r.healStage = ""
		r.lastHeal = time.Now()
		if ok {
			r.fails, r.baseline, r.backoff = 0, 0, 0
			r.status = "up"
			r.err = ""
		} else {
			r.status = "degraded"
			if r.backoff == 0 {
				r.backoff = time.Minute
			} else if r.backoff < 10*time.Minute {
				r.backoff *= 2
			}
			r.err = "самолечение не нашло рабочей замены, повтор позже"
		}
		m.mu.Unlock()
	}()
	if t == nil {
		return
	}
	m.logf(t.Name, "warn", "самолечение: %s", reason)

	// 0. same endpoint, new local port (also re-resolves imported endpoints)
	n, got := m.tryPorts(ctx, id, portTries, func(i int) {
		m.setStage(id, fmt.Sprintf("смена локального порта: %d/%d", i, portTries))
	})
	if ctx.Err() != nil {
		return
	}
	if got && m.verifyTraffic(ctx, id) {
		m.logf(t.Name, "info", "восстановлено, помогло: %s", portNote(n))
		ok = true
		return
	}
	if t.Kind != "warp" {
		m.logf(t.Name, "warn", "не помогло: %s", portNote(n))
		return
	}
	ok = m.healWarp(ctx, id)
}

func (m *Manager) scanOpts(set store.Settings, want int, progress func(done, total, good int)) warp.ScanOptions {
	target, err := netip.ParseAddr(set.ProbeTarget)
	if err != nil {
		target = netip.MustParseAddr("1.1.1.1")
	}
	return warp.ScanOptions{
		Concurrency: set.ScanConcurrency,
		Timeout:     time.Duration(set.ScanTimeoutMs) * time.Millisecond,
		PingTarget:  target,
		PingCount:   4,
		Want:        want,
		Fwmark:      set.Fwmark,
		MaxLoss:     float64(set.LossMaxPct) / 100,
		Progress:    progress,
	}
}

func ports(set store.Settings) []int {
	p := append([]int(nil), warp.PrimaryPorts...)
	if set.ScanExtendedPorts {
		p = append(p, warp.ExtendedPorts...)
	}
	return p
}

// candidates builds a candidate list: known good endpoints first, then random.
// A generated QUIC I1 is rebuilt per candidate with a random SNI, so one
// scan tries many disguises; a user-set i1 (ovI1) and the I1 of an imported
// config are never replaced.
func candidates(good []string, exclude string, perPool int, ports []int, profile string, params map[string]string, keepalive string, ovI1 bool) []warp.Candidate {
	seen := map[string]bool{exclude: true}
	var out []warp.Candidate
	add := func(ep string) {
		if seen[ep] {
			return
		}
		seen[ep] = true
		p := params
		if len(out) > 0 {
			p = warp.WithFreshMask(params, ovI1 || profile == "imported")
		}
		out = append(out, warp.Candidate{Endpoint: ep, Profile: profile, Params: p, Keepalive: keepalive, Mask: warp.MaskLabel(p["i1"])})
	}
	for _, ep := range good {
		add(ep)
	}
	for _, ep := range warp.RandomEndpoints(perPool, ports) {
		add(ep)
	}
	return out
}

// maskVariants returns the param sets a scan tries in turn. The auto mask
// mode tries the current disguise first and then the other one (QUIC ↔
// WebRTC); a fixed mode, a user-set i1 or an imported config's own params
// give a single set.
func maskVariants(p map[string]string, mode, profile string, ovI1 bool) []map[string]string {
	out := []map[string]string{p}
	if ovI1 || mode != warp.MaskAuto || profile == "imported" {
		return out
	}
	switch warp.MaskKind(p["i1"]) {
	case warp.MaskQUIC:
		out = append(out, warp.ApplyMaskMode(p, warp.MaskWebRTC))
	case warp.MaskWebRTC:
		out = append(out, warp.ApplyMaskMode(p, warp.MaskQUIC))
	}
	return out
}

// maskStage names the disguise in a stage label when more than one is tried.
func maskStage(stage string, p map[string]string, n int) string {
	if n < 2 {
		return stage
	}
	if warp.MaskKind(p["i1"]) == warp.MaskWebRTC {
		return stage + " (WebRTC)"
	}
	return stage + " (QUIC)"
}

func mergeParams(base, over map[string]string) (map[string]string, string) {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	ka := ""
	for k, v := range over {
		if k == "keepalive" {
			ka = v
			continue
		}
		if v == "" {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out, ka
}

func goodList(res []warp.Result, prev []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range res {
		if r.OK && !seen[r.Endpoint] {
			seen[r.Endpoint] = true
			out = append(out, r.Endpoint)
		}
	}
	for _, e := range prev {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func (m *Manager) healWarp(ctx context.Context, id string) bool {
	t, ok := m.st.Tunnel(id)
	if !ok || t.Warp == nil {
		return false
	}
	set := m.st.Settings()
	w := t.Warp
	identity := warp.Identity{PrivateKey: w.Account.PrivateKey, PeerKey: w.Account.PeerKey, AddrV4: w.Account.AddrV4}
	progress := func(stage string) func(int, int, int) {
		return func(done, total, good int) {
			m.setStage(id, fmt.Sprintf("%s: %d/%d, рабочих %d", stage, done, total, good))
		}
	}

	// a chosen mask mode: every candidate carries only that disguise
	_, ovI1 := w.Overrides["i1"]
	masked := func(p map[string]string) map[string]string {
		if ovI1 || w.MaskMode == warp.MaskAuto {
			return p
		}
		return warp.ApplyMaskMode(p, w.MaskMode)
	}

	// 1. same profile, new endpoint
	cur := w.Params
	if warp.MaskKind(cur["i1"]) != w.MaskMode {
		cur = masked(cur)
	}
	params, ka := mergeParams(cur, w.Overrides)
	if ka == "" {
		ka = w.Keepalive
	}
	var res []warp.Result
	vs := maskVariants(params, w.MaskMode, w.Profile, ovI1)
	for _, pv := range vs {
		cands := candidates(w.GoodEndpoints, w.Endpoint, set.ScanPerPool, ports(set), w.Profile, pv, ka, ovI1)
		r := warp.Scan(ctx, identity, cands, m.scanOpts(set, 3, progress(maskStage("поиск эндпоинта", pv, len(vs)))))
		if ctx.Err() != nil {
			return false
		}
		if len(r) > 0 && r[0].OK {
			return m.applyWarp(ctx, id, nil, w.Profile, nil, "", r, "новый эндпоинт")
		}
		res = append(res, r...)
	}

	// 2. rotate profiles
	for _, pn := range warp.RotationOrder(w.Profile, set.RotateProfiles) {
		p, _ := warp.GetProfile(pn)
		pp := masked(p.Params())
		mp, ka2 := mergeParams(pp, w.Overrides)
		if ka2 == "" {
			ka2 = p.Keepalive
		}
		vs := maskVariants(mp, w.MaskMode, pn, ovI1)
		for _, pv := range vs {
			cands := candidates(goodList(res, w.GoodEndpoints), "", 1, warp.PrimaryPorts, pn, pv, ka2, ovI1)
			r2 := warp.Scan(ctx, identity, cands, m.scanOpts(set, 2, progress(maskStage("профиль "+pn, pv, len(vs)))))
			if ctx.Err() != nil {
				return false
			}
			if len(r2) > 0 && r2[0].OK {
				return m.applyWarp(ctx, id, nil, pn, pp, p.Keepalive, r2, "смена профиля на "+pn)
			}
		}
	}

	// 3. re-register
	if !set.Reregister {
		m.logf(t.Name, "error", "рабочих эндпоинтов не найдено")
		return false
	}
	m.setStage(id, "перерегистрация WARP")
	acc, err := warp.RegisterAuto(ctx, set.APIOptions(), func(f string, a ...any) { m.logf(t.Name, "info", f, a...) })
	if err != nil {
		m.logf(t.Name, "error", "перерегистрация: %v", err)
		return false
	}
	newID := warp.Identity{PrivateKey: acc.PrivateKey, PeerKey: acc.PeerKey, AddrV4: acc.AddrV4}
	prof := w.Profile
	base := w.Params
	kaBase := w.Keepalive
	if p, ok := warp.GetProfile(warp.DefaultProfile); ok && (prof == "imported" || warp.IsLegacy(prof)) {
		prof, base, kaBase = p.Name, p.Params(), p.Keepalive
	}
	if warp.MaskKind(base["i1"]) != w.MaskMode {
		base = masked(base)
	}
	mp, ka3 := mergeParams(base, w.Overrides)
	if ka3 == "" {
		ka3 = kaBase
	}
	vs = maskVariants(mp, w.MaskMode, prof, ovI1)
	for _, pv := range vs {
		cands := candidates(goodList(res, w.GoodEndpoints), "", set.ScanPerPool, ports(set), prof, pv, ka3, ovI1)
		r3 := warp.Scan(ctx, newID, cands, m.scanOpts(set, 3, progress(maskStage("новый аккаунт", pv, len(vs)))))
		if ctx.Err() != nil {
			return false
		}
		if len(r3) > 0 && r3[0].OK {
			return m.applyWarp(ctx, id, acc, prof, base, kaBase, r3, "новый аккаунт WARP")
		}
	}
	m.logf(t.Name, "error", "самолечение не удалось: ни один вариант не работает")
	return false
}

// applyWarp stores the winning candidate, hot-applies it and waits for its
// handshake.
func (m *Manager) applyWarp(ctx context.Context, id string, acc *warp.Account, profile string, params map[string]string, keepalive string, res []warp.Result, why string) bool {
	since := time.Now()
	dev := m.storeWarp(ctx, id, acc, profile, params, keepalive, res, why)
	t, ok := m.st.Tunnel(id)
	if dev == nil || !ok {
		return false
	}
	if waitFreshHandshake(ctx, dev, since, portWait) {
		return true
	}
	n, got := m.tryPorts(ctx, id, portTries, func(i int) {
		m.setStage(id, fmt.Sprintf("новый эндпоинт, смена локального порта: %d/%d", i, portTries))
	})
	if got {
		m.logf(t.Name, "info", "рукопожатие с новым эндпоинтом после смены локального порта (%d)", n)
		return true
	}
	m.logf(t.Name, "warn", "новый эндпоинт не отвечает и после %d смен локального порта", n)
	return false
}

// storeWarp saves the winning candidate and applies it to the running device,
// which it returns; nil if the tunnel was stopped meanwhile or applying failed.
func (m *Manager) storeWarp(ctx context.Context, id string, acc *warp.Account, profile string, params map[string]string, keepalive string, res []warp.Result, why string) *engine.Device {
	defer m.lock(id)()
	if ctx.Err() != nil {
		return nil
	}
	t, ok := m.st.Tunnel(id)
	if !ok {
		return nil
	}
	best := res[0]
	w := t.Warp
	if acc != nil {
		w.Account = *acc
	}
	if params != nil {
		w.Profile = profile
		w.Params = params
		w.Keepalive = keepalive
	}
	if _, ov := w.Overrides["i1"]; !ov && best.Mask != "" && w.Profile != "imported" {
		w.Params = withMask(w.Params, best.Params)
	}
	w.Endpoint = best.Endpoint
	w.GoodEndpoints = goodList(res, w.GoodEndpoints)
	if err := m.st.PutTunnel(t); err != nil {
		m.logf(t.Name, "error", "сохранение: %v", err)
		return nil
	}
	if err := m.reapply(id); err != nil {
		m.logf(t.Name, "error", "применение: %v", err)
		return nil
	}
	m.logf(t.Name, "info", "%s: %s (профиль %s%s, RTT %.0f мс, потери %.0f%%)", why, best.Endpoint, w.Profile, maskNote(best.Mask), best.RTT, best.Loss*100)
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.rt[id]; r != nil {
		return r.dev
	}
	return nil
}

// verifyTraffic pings through the tunnel once and checks loss/RTT limits.
func (m *Manager) verifyTraffic(ctx context.Context, id string) bool {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return false
	}
	set := m.st.Settings()
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return false
	}
	var src netip.Addr
	if a := addrsOf(cfg); len(a) > 0 {
		src = a[0].Addr()
	}
	target, err := netip.ParseAddr(set.ProbeTarget)
	if err != nil {
		if ips, err := engine.LookupIPv4(ctx, set.ProbeTarget); err == nil {
			target = ips[0]
		} else {
			target = netip.MustParseAddr("1.1.1.1")
		}
	}
	pr, err := engine.PingVia(ctx, t.Iface, src, target, set.ProbeCount, 200*time.Millisecond, 1500*time.Millisecond)
	if err != nil {
		return false
	}
	rtt := float64(pr.AvgRTT().Microseconds()) / 1000
	if !(pr.Loss()*100 <= float64(set.LossMaxPct) && pr.Recv > 0 && rtt <= float64(set.RTTMaxMs)) {
		return false
	}
	// some DPI cuts the flow a few seconds after it starts: check again
	select {
	case <-time.After(8 * time.Second):
	case <-ctx.Done():
		return false
	}
	pr, err = engine.PingVia(ctx, t.Iface, src, target, 3, 200*time.Millisecond, 1500*time.Millisecond)
	return err == nil && pr.Recv > 0
}
