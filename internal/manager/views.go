package manager

import (
	"sort"

	"awg-lite/internal/engine"
	"awg-lite/internal/health"
	"awg-lite/internal/keenetic"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// TunnelView is the UI representation of a tunnel.
type TunnelView struct {
	*store.Tunnel
	Status    string             `json:"status"`
	Error     string             `json:"error,omitempty"`
	HealStage string             `json:"heal_stage,omitempty"`
	Peers     []engine.PeerStats `json:"peers,omitempty"`
	Samples   []health.Sample    `json:"samples,omitempty"`
	Baseline  float64            `json:"baseline"`
	Fails     int                `json:"fails"`
	Version   string             `json:"version"`
	Effective map[string]string  `json:"effective,omitempty"`
	Mask      string             `json:"mask,omitempty"` // SNI of a QUIC I1, if any
	Uptime    float64            `json:"uptime"`
	NDM       string             `json:"ndm,omitempty"`     // Keenetic interface (OpkgTunN), if registered
	DNSEff    []string           `json:"dns_eff,omitempty"` // resolvers bound to it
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
		if r, err := m.runner(t.ID); err == nil {
			r.fill(&v)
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
		return "", errNoTunnel
	}
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return "", err
	}
	return cfg.Render(), nil
}
