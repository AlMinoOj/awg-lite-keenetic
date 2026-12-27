package manager

import (
	"errors"
	"maps"
	"strings"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// TunnelPatch is a partial tunnel update from the UI.
type TunnelPatch struct {
	Name      *string           `json:"name"`
	Monitor   *bool             `json:"monitor"`
	AutoHeal  *bool             `json:"auto_heal"`
	MTU       *int              `json:"mtu"`
	Profile   *string           `json:"profile"`   // warp: switch base profile
	Endpoint  *string           `json:"endpoint"`  // warp: manual endpoint
	Overrides map[string]string `json:"overrides"` // warp: replaces overrides
	MaskMode  *string           `json:"mask_mode"` // warp: "" | quic | webrtc
	DNS       *string           `json:"dns"`       // resolvers for the Keenetic interface; "" = default
	Config    *string           `json:"config"`    // import: replace .conf / vpn://
}

// change is what a patch did to a tunnel.
type change struct {
	wire     bool // the device needs the new config
	search   bool // a running search for a replacement works from old data
	firmware bool // the Keenetic record is out of date
}

// apply edits t. On an error t must not be saved.
func (p TunnelPatch) apply(t *store.Tunnel, sites warp.Domains) (ch change, warns []string, err error) {
	if p.Name != nil {
		if name := strings.TrimSpace(*p.Name); name != "" && name != t.Name {
			t.Name, ch.firmware = name, true
		}
	}
	if p.DNS != nil {
		dns, err := ParseDNS(*p.DNS)
		if err != nil {
			return ch, nil, err
		}
		if strings.Join(dns, ",") != strings.Join(t.DNS, ",") {
			t.DNS, ch.firmware = dns, true
		}
	}
	if p.Monitor != nil {
		t.Monitor = *p.Monitor
	}
	if p.AutoHeal != nil {
		t.AutoHeal = *p.AutoHeal
	}
	if p.MTU != nil && *p.MTU != t.MTU {
		if *p.MTU != 0 && (*p.MTU < 576 || *p.MTU > 1500) {
			return ch, nil, errors.New("MTU должен быть 576-1500 (0 — из конфига)")
		}
		t.MTU = *p.MTU
		warns = append(warns, mtuNote)
	}
	if p.Config == nil && p.Profile == nil && p.MaskMode == nil && p.Overrides == nil && p.Endpoint == nil {
		return ch, warns, nil
	}

	before, mtu := wireOf(t)
	var recipe warp.Recipe
	if t.Warp != nil {
		recipe = t.Warp.Recipe
	}
	w, err := p.applyConnection(t, sites)
	warns = append(warns, w...)
	if err != nil {
		return ch, warns, err
	}
	if _, err := EffectiveConfig(t); err != nil {
		return ch, warns, err
	}
	after, newMTU := wireOf(t)
	ch.wire = after != before
	ch.search = ch.wire || t.Warp != nil && (t.Warp.MaskMode != recipe.MaskMode || !maps.Equal(t.Warp.Overrides, recipe.Overrides))
	ch.firmware = ch.firmware || ch.wire || newMTU != mtu
	if newMTU != mtu {
		warns = append(warns, mtuNote)
	}
	return ch, warns, nil
}

// applyConnection edits the part that decides how the tunnel connects.
func (p TunnelPatch) applyConnection(t *store.Tunnel, sites warp.Domains) (warns []string, err error) {
	if p.Config != nil {
		if t.Kind != "import" {
			return nil, errors.New("замена конфига доступна только для импортированных туннелей")
		}
		cfg, warns, err := awgconf.ParseAny(*p.Config)
		if err != nil {
			return warns, err
		}
		t.Config = cfg
		return warns, nil
	}
	w := t.Warp
	if t.Kind != "warp" || w == nil {
		return nil, nil
	}
	newProfile := p.Profile != nil && *p.Profile != w.Profile
	newMode := p.MaskMode != nil && *p.MaskMode != w.MaskMode
	if w.Profile == warp.ProfileImported && (newProfile || newMode) {
		return nil, errors.New("у импортированного конфига профиль и маска I1 не меняются")
	}
	if p.Overrides != nil {
		ov, server, err := warp.ParseOverrides(p.Overrides)
		if err != nil {
			return nil, err
		}
		if len(server) > 0 {
			warns = append(warns, serverSideNote(server))
		}
		w.Recipe = w.Recipe.WithOverrides(ov, sites)
	}
	if newMode {
		if w.Recipe, err = w.Recipe.WithMaskMode(*p.MaskMode, sites); err != nil {
			return warns, err
		}
	}
	if newProfile {
		if w.Recipe, err = w.Recipe.WithProfile(*p.Profile, sites); err != nil {
			return warns, err
		}
	}
	if p.Endpoint != nil {
		if ep := strings.TrimSpace(*p.Endpoint); ep != "" {
			w.Endpoint = ep
		}
	}
	return warns, nil
}

const mtuNote = "MTU применится после перезапуска туннеля"

// wireOf returns what the device is configured with, to tell whether an edit
// changed it, and separately the MTU, which belongs to the interface.
func wireOf(t *store.Tunnel) (config string, mtu int) {
	cfg, err := EffectiveConfig(t)
	if err != nil {
		return "", 0
	}
	mtu = mtuOf(cfg)
	cfg.Interface.MTU = 0
	return cfg.Render(), mtu
}
