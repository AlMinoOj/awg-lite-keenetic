package manager

import (
	"maps"
	"sort"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/health"
	"awg-lite/internal/warp"
)

// TunnelView is what the panel gets to know about a tunnel. The fields are
// listed one by one on purpose: what is added to the stored tunnel, possibly a
// secret, does not reach the browser by itself.
type TunnelView struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Iface    string    `json:"iface"`
	Kind     string    `json:"kind"` // import | warp
	Enabled  bool      `json:"enabled"`
	Monitor  bool      `json:"monitor"`
	AutoHeal bool      `json:"auto_heal"`
	MTU      int       `json:"mtu"` // 0: as in the config
	Created  time.Time `json:"created"`
	Endpoint string    `json:"endpoint,omitempty"` // as configured
	Warp     *WarpView `json:"warp,omitempty"`

	Version   string            `json:"version"`
	Effective map[string]string `json:"effective,omitempty"` // AWG params in use
	Mask      string            `json:"mask,omitempty"`      // label of the I1 mask, see warp.MaskLabel
	MaskKind  string            `json:"mask_kind,omitempty"`

	NDM        string   `json:"ndm,omitempty"`         // Keenetic interface (OpkgTunN), if registered
	DNS        []string `json:"dns,omitempty"`         // resolvers for it set by the user
	DNSDefault []string `json:"dns_default,omitempty"` // and those used without them

	Status    string             `json:"status"` // down, starting or a session's
	Error     string             `json:"error,omitempty"`
	HealStage string             `json:"heal_stage,omitempty"`
	Peers     []engine.PeerStats `json:"peers,omitempty"`
	Samples   []health.Sample    `json:"samples,omitempty"`
	Traffic   []TrafficPoint     `json:"traffic,omitempty"`
	Baseline  float64            `json:"baseline"`
	Fails     int                `json:"fails"`
	Uptime    float64            `json:"uptime"`
}

// WarpView is the WARP part of a TunnelView.
type WarpView struct {
	Profile   string            `json:"profile"`
	Imported  bool              `json:"imported"` // came with a config: profile and mask are fixed
	MaskMode  string            `json:"mask_mode"`
	Overrides map[string]string `json:"overrides,omitempty"`
}

// Views describes all tunnels for the panel.
func (m *Manager) Views() []TunnelView {
	ts := m.st.Tunnels()
	sort.Slice(ts, func(i, j int) bool { return ts[i].Iface < ts[j].Iface })
	out := make([]TunnelView, 0, len(ts))
	for _, t := range ts {
		v := TunnelView{
			ID: t.ID, Name: t.Name, Iface: t.Iface, Kind: t.Kind, Enabled: t.Enabled, Monitor: t.Monitor, AutoHeal: t.AutoHeal,
			MTU: t.MTU, Created: t.Created, DNS: t.DNS, NDM: m.kn.Record(t.Iface), Status: "down",
		}
		if w := t.Warp; w != nil {
			v.Endpoint = w.Endpoint
			v.Warp = &WarpView{Profile: w.Profile, Imported: w.Profile == warp.ProfileImported, MaskMode: w.MaskMode, Overrides: withoutKeys(w.Overrides)}
		}
		if cfg, err := EffectiveConfig(t); err == nil {
			i1 := cfg.Interface.AWG["i1"]
			v.Endpoint, v.Version, v.Effective = endpointOf(cfg), cfg.Version(), withoutKeys(cfg.Interface.AWG)
			v.Mask, v.MaskKind = warp.MaskLabel(i1), warp.MaskKind(i1)
			v.DNSDefault = defaultDNS(t, cfg)
		}
		if r, err := m.runner(t.ID); err == nil {
			r.fill(&v)
		}
		out = append(out, v)
	}
	return out
}

// withoutKeys drops the params that are secrets, not settings.
func withoutKeys(params map[string]string) map[string]string {
	out := maps.Clone(params)
	for _, p := range awgconf.Params {
		if p.Kind == "key" {
			delete(out, p.UAPI)
		}
	}
	return out
}

// ExportConf returns the effective .conf of a tunnel.
func (m *Manager) ExportConf(id string) (string, error) {
	t, ok := m.st.Tunnel(id)
	if !ok {
		return "", errNoTunnel
	}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return "", err
	}
	return cfg.Render(), nil
}
