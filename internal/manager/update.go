package manager

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/keenetic"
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

// Update applies a patch and hot-reapplies the tunnel.
func (m *Manager) Update(id string, p TunnelPatch) ([]string, error) {
	defer m.lock(id)()
	t, ok := m.st.Tunnel(id)
	if !ok {
		return nil, errors.New("туннель не найден")
	}
	var warns []string
	needApply := false
	newEndpoint := false
	ndmSync := false
	if p.Name != nil && strings.TrimSpace(*p.Name) != "" && strings.TrimSpace(*p.Name) != t.Name {
		t.Name = strings.TrimSpace(*p.Name)
		ndmSync = true
	}
	if p.DNS != nil {
		dns, err := ParseDNS(*p.DNS)
		if err != nil {
			return nil, err
		}
		if strings.Join(dns, ",") != strings.Join(t.DNS, ",") {
			t.DNS = dns
			ndmSync = true
		}
	}
	if p.Monitor != nil {
		t.Monitor = *p.Monitor
	}
	if p.AutoHeal != nil {
		t.AutoHeal = *p.AutoHeal
	}
	if p.MTU != nil {
		if *p.MTU != 0 && (*p.MTU < 576 || *p.MTU > 1500) {
			return nil, errors.New("MTU должен быть 576-1500 (0 — из конфига)")
		}
		if t.MTU != *p.MTU {
			warns = append(warns, "MTU применится после перезапуска туннеля")
		}
		t.MTU = *p.MTU
	}
	if p.Config != nil {
		if t.Kind != "import" {
			return nil, errors.New("замена конфига доступна только для импортированных туннелей")
		}
		cfg, w, err := awgconf.ParseAny(*p.Config)
		warns = append(warns, w...)
		if err != nil {
			return warns, err
		}
		t.Config = cfg
		needApply, newEndpoint = true, true
	}
	if t.Kind == "warp" && t.Warp != nil {
		if t.Warp.Profile == "imported" && (p.Profile != nil && *p.Profile != t.Warp.Profile || p.MaskMode != nil && *p.MaskMode != t.Warp.MaskMode) {
			return nil, errors.New("у импортированного конфига профиль и маска I1 не меняются")
		}
		if p.Profile != nil && *p.Profile != t.Warp.Profile {
			pr, ok := warp.GetProfile(*p.Profile)
			if !ok {
				return nil, fmt.Errorf("неизвестный профиль %q", *p.Profile)
			}
			t.Warp.Profile = pr.Name
			t.Warp.Params = pr.Params()
			t.Warp.Keepalive = pr.Keepalive
			needApply = true
		}
		if p.MaskMode != nil && *p.MaskMode != t.Warp.MaskMode {
			if !warp.ValidMaskMode(*p.MaskMode) {
				return nil, fmt.Errorf("неизвестный режим маски %q", *p.MaskMode)
			}
			t.Warp.MaskMode = *p.MaskMode
		}
		// a chosen mask mode applies to the current params right away
		_, ovI1 := t.Warp.Overrides["i1"]
		if p.Overrides != nil {
			_, ovI1 = p.Overrides["i1"]
		}
		if mm := t.Warp.MaskMode; mm != warp.MaskAuto && !ovI1 && warp.MaskKind(t.Warp.Params["i1"]) != mm {
			t.Warp.Params = warp.ApplyMaskMode(t.Warp.Params, mm)
			needApply = true
		}
		if p.Endpoint != nil {
			if ep := strings.TrimSpace(*p.Endpoint); ep != "" && ep != t.Warp.Endpoint {
				t.Warp.Endpoint = ep
				needApply, newEndpoint = true, true
			}
		}
		if p.Overrides != nil {
			ov := map[string]string{}
			var server []string
			for k, v := range p.Overrides {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if k == "" {
					continue
				}
				if k == "keepalive" {
					ov[k] = v
					continue
				}
				prm, ok := awgconf.LookupParam(k)
				if !ok {
					return nil, fmt.Errorf("неизвестный параметр %q", k)
				}
				if v != "" {
					if err := awgconf.ValidateParam(prm.UAPI, v); err != nil {
						return nil, err
					}
				}
				if prm.ServerSide {
					server = append(server, prm.Conf)
				}
				ov[prm.UAPI] = v
			}
			if len(server) > 0 {
				sort.Strings(server)
				warns = append(warns, "WARP не поддерживает серверные параметры, они будут проигнорированы: "+strings.Join(server, ", "))
			}
			if !maps.Equal(ov, t.Warp.Overrides) {
				t.Warp.Overrides = ov
				needApply = true
			}
		}
	}
	if needApply {
		cfg, err := EffectiveConfig(t)
		if err != nil {
			return warns, err
		}
		if newEndpoint {
			if err := checkEndpoints(m.ctx, cfg); err != nil {
				return warns, err
			}
		}
	}
	if err := m.st.PutTunnel(t); err != nil {
		return warns, err
	}
	if needApply {
		if err := m.reapply(id); err != nil {
			return warns, err
		}
		m.logf(t.Name, "info", "настройки применены")
	}
	if (ndmSync || needApply) && keeneticRec(t) != "" && m.ndmOn() {
		cfg, err := EffectiveConfig(t)
		if err == nil {
			m.mu.Lock()
			running := m.rt[id] != nil && m.rt[id].dev != nil
			m.mu.Unlock()
			if err := m.ndmPrepare(t, cfg, running); err != nil {
				warns = append(warns, "Keenetic: "+err.Error())
			}
		}
	}
	return warns, nil
}

// checkEndpoints makes sure every peer endpoint is usable before it is saved.
func checkEndpoints(ctx context.Context, cfg *awgconf.Config) error {
	for _, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		if _, err := engine.ResolveEndpoint(ctx, p.Endpoint); err != nil {
			return fmt.Errorf("эндпоинт %s не подходит, изменения не сохранены: %w", p.Endpoint, err)
		}
	}
	return nil
}

// Restart recreates the interface (needed for MTU changes).
func (m *Manager) Restart(id string) error {
	defer m.lock(id)()
	t, ok := m.st.Tunnel(id)
	if !ok {
		return errors.New("туннель не найден")
	}
	if !t.Enabled {
		return errors.New("туннель выключен, сначала включите его")
	}
	return m.start(id, 0)
}

func keeneticRec(t *store.Tunnel) string { return keenetic.RecOf(t.Iface) }
