package manager

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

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

// CreateWarp registers a WARP account, finds a working endpoint/profile and
// brings up a new tunnel. Runs as a background job; returns its ID.
func (m *Manager) CreateWarp(name, profile, maskMode string, overrides map[string]string) (string, error) {
	set := m.st.Settings()
	if profile == "" {
		profile = warp.DefaultProfile
	}
	if profile == "auto" || warp.IsLegacy(profile) {
		profile = warp.RotationOrder("", set.RotateProfiles)[0] // never empty, see Normalize
	}
	ov, server, err := warp.ParseOverrides(overrides)
	if err != nil {
		return "", err
	}
	recipe, err := warp.NewRecipe(profile, maskMode, ov, set.MaskDomains)
	if err != nil {
		return "", err
	}
	iface, release := m.reserveIface()
	if name == "" {
		name = "warp-" + iface
	}
	if len(server) > 0 {
		m.logf(name, "warn", "%s", serverSideNote(server))
	}
	j, ctx := m.newJob("warp")
	go func() {
		defer release()
		defer j.cancel()
		tid, err := m.createWarp(ctx, j, name, iface, recipe, set)
		if ctx.Err() != nil && tid == "" {
			err = errors.New("отменено")
		}
		m.jobUpdate(j, func(j *Job) {
			if err != nil {
				j.Status, j.Error, j.TunnelID = "error", err.Error(), tid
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

func (m *Manager) createWarp(ctx context.Context, j *Job, name, iface string, recipe warp.Recipe, set store.Settings) (string, error) {
	s := m.newSearch(ctx, set, name)
	s.Recipe = recipe
	s.Stage = func(stage, progress string) {
		m.jobUpdate(j, func(j *Job) { j.Stage, j.Progress = stage, progress })
	}
	s.Results = func(res []warp.Result) {
		m.jobUpdate(j, func(j *Job) { j.Results = res })
	}
	f, err := m.find.Find(ctx, s)
	if err != nil {
		return "", err
	}
	t := &store.Tunnel{
		ID: newID(), Name: name, Iface: iface, Kind: "warp",
		Enabled: true, Monitor: true, AutoHeal: true, MTU: 1280, Created: time.Now(),
		Warp: &store.WarpInfo{Account: *f.Account, Recipe: f.Recipe, Endpoint: f.Endpoint, GoodEndpoints: f.Good},
	}
	if err := m.st.PutTunnel(t); err != nil {
		return "", err
	}
	m.logf(name, "info", "найден эндпоинт %s", describe(f))
	if err := m.Start(t.ID); err != nil {
		return t.ID, fmt.Errorf("туннель сохранён, но не запустился: %w", err)
	}
	return t.ID, nil
}

// newSearch fills in what every search for a WARP connection takes from the
// settings.
func (m *Manager) newSearch(ctx context.Context, set store.Settings, tunnel string) warp.Search {
	ports := append([]int(nil), warp.PrimaryPorts...)
	if set.ScanExtendedPorts {
		ports = append(ports, warp.ExtendedPorts...)
	}
	return warp.Search{
		Rotate: set.RotateProfiles, Reregister: set.Reregister, API: set.APIOptions(),
		PerPool: set.ScanPerPool, Ports: ports, Domains: set.MaskDomains,
		Options: warp.ScanOptions{
			Concurrency: set.ScanConcurrency,
			Timeout:     time.Duration(set.ScanTimeoutMs) * time.Millisecond,
			PingTarget:  m.probe.Target(ctx, set.ProbeTarget),
			PingCount:   4,
			Fwmark:      set.Fwmark,
			MaxLoss:     float64(set.LossMaxPct) / 100,
		},
		Logf: func(f string, a ...any) { m.logf(tunnel, "info", f, a...) },
	}
}

// describe is a found connection in one log line.
func describe(f *warp.Found) string {
	mask := ""
	if f.Mask != "" {
		mask = ", маска " + f.Mask
	}
	return fmt.Sprintf("%s (профиль %s%s, RTT %.0f мс, потери %.0f%%)", f.Endpoint, f.Recipe.Profile, mask, f.RTT, f.Loss*100)
}

func serverSideNote(params []string) string {
	return "WARP не поддерживает серверные параметры, они будут проигнорированы: " + strings.Join(params, ", ")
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
