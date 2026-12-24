package manager

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// CreateWarp registers a WARP account, finds a working endpoint/profile and
// brings up a new tunnel. Runs as a background job; returns its ID.
func (m *Manager) CreateWarp(name, profile, maskMode string, overrides map[string]string) (string, error) {
	if profile == "" {
		profile = warp.DefaultProfile
	}
	if _, ok := warp.GetProfile(profile); !ok && profile != "auto" {
		return "", fmt.Errorf("неизвестный профиль %q", profile)
	}
	if !warp.ValidMaskMode(maskMode) {
		return "", fmt.Errorf("неизвестный режим маски %q", maskMode)
	}
	iface, release := m.reserveIface()
	if name == "" {
		name = "warp-" + iface
	}
	j, ctx := m.newJob("warp")
	go func() {
		defer release()
		defer j.cancel()
		tid, err := m.createWarp(ctx, j, name, iface, profile, maskMode, overrides)
		m.jobUpdate(j, func(j *Job) {
			if err != nil {
				j.Status, j.Error = "error", err.Error()
			} else {
				j.Status, j.TunnelID, j.Stage = "done", tid, "готово"
			}
		})
		if err != nil {
			m.logf(name, "error", "создание WARP: %v", err)
		}
	}()
	return j.ID, nil
}

func (m *Manager) createWarp(ctx context.Context, j *Job, name, iface, profile, maskMode string, overrides map[string]string) (string, error) {
	set := m.st.Settings()
	m.jobUpdate(j, func(j *Job) { j.Stage = "регистрация аккаунта WARP" })
	acc, err := warp.RegisterAuto(ctx, set.APIOptions(), func(f string, a ...any) { m.logf(name, "info", f, a...) })
	if err != nil {
		return "", err
	}
	m.logf(name, "info", "зарегистрирован аккаунт WARP %s", acc.ID)
	id := warp.Identity{PrivateKey: acc.PrivateKey, PeerKey: acc.PeerKey, AddrV4: acc.AddrV4}

	order := []string{profile}
	if profile == "auto" || warp.IsLegacy(profile) {
		order = nil
	}
	order = append(order, warp.RotationOrder(profile, set.RotateProfiles)...)
	var good []string
	for i, pn := range order {
		p, _ := warp.GetProfile(pn)
		_, ovI1 := overrides["i1"]
		base := p.Params()
		if !ovI1 {
			base = warp.ApplyMaskMode(base, maskMode)
		}
		params, ka := mergeParams(base, overrides)
		if ka == "" {
			ka = p.Keepalive
		}
		perPool, prts := set.ScanPerPool, ports(set)
		if i > 0 {
			perPool, prts = 1, warp.PrimaryPorts
		}
		var res, shown []warp.Result
		vs := maskVariants(params, maskMode, pn, ovI1)
		for _, pv := range vs {
			cands := candidates(good, "", perPool, prts, pn, pv, ka, ovI1)
			stage := maskStage("сканирование, профиль "+pn, pv, len(vs))
			m.jobUpdate(j, func(j *Job) { j.Stage = stage; j.Progress = "" })
			res = warp.Scan(ctx, id, cands, m.scanOpts(set, 3, func(done, total, g int) {
				m.jobUpdate(j, func(j *Job) { j.Progress = fmt.Sprintf("%d/%d, рабочих %d", done, total, g) })
			}))
			if ctx.Err() != nil {
				return "", errors.New("отменено")
			}
			shown = append(shown, res...)
			sort.SliceStable(shown, func(a, b int) bool { return warp.Better(shown[a], shown[b]) })
			m.jobUpdate(j, func(j *Job) { j.Results = append([]warp.Result(nil), shown...) })
			if len(res) > 0 && res[0].OK {
				break
			}
		}
		if len(res) > 0 && res[0].OK {
			if !ovI1 && res[0].Mask != "" {
				base = withMask(base, res[0].Params)
			}
			t := &store.Tunnel{
				ID: newID(), Name: name, Iface: iface, Kind: "warp",
				Enabled: true, Monitor: true, AutoHeal: true, MTU: 1280, Created: time.Now(),
				Warp: &store.WarpInfo{
					Account:       *acc,
					Profile:       pn,
					Params:        base,
					Overrides:     overrides,
					Keepalive:     p.Keepalive,
					Endpoint:      res[0].Endpoint,
					GoodEndpoints: goodList(res, nil),
					MaskMode:      maskMode,
				},
			}
			if err := m.st.PutTunnel(t); err != nil {
				return "", err
			}
			m.logf(name, "info", "найден эндпоинт %s (профиль %s%s, RTT %.0f мс)", res[0].Endpoint, pn, maskNote(res[0].Mask), res[0].RTT)
			if err := m.Start(t.ID); err != nil {
				return t.ID, fmt.Errorf("туннель сохранён, но не запустился: %w", err)
			}
			return t.ID, nil
		}
		// endpoints that completed a handshake but passed no traffic: retry them with other profiles
		for _, r := range res {
			if r.Handshake > 0 {
				good = append(good, r.Endpoint)
			}
		}
		if len(good) > 10 {
			good = good[:10]
		}
	}
	return "", errors.New("ни один эндпоинт/профиль не прошёл проверку (возможно, WARP блокируется полностью)")
}
