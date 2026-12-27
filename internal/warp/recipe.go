package warp

import (
	"fmt"
	"maps"
	"sort"
	"strings"

	"awg-lite/internal/awgconf"
)

// ProfileImported marks params that came with an imported config: awg-lite
// has no generator for them, so they are used exactly as given.
const ProfileImported = "imported"

// Recipe is everything that decides how a WARP tunnel is disguised. The order
// in which its layers go on top of each other (generated params, then the I1
// disguise, then the user's own params) is known only here, so what a scan
// tested is what the tunnel runs.
//
// A Recipe is a value: its methods return changed copies and never modify the
// maps of the original.
type Recipe struct {
	// Profile is the base profile, or ProfileImported.
	Profile string `json:"profile"`
	// Params are the concrete params generated for Profile, disguise included.
	Params map[string]string `json:"params"`
	// Overrides are the user's params on top of Params; "" deletes a param.
	// The pseudo-key "keepalive" overrides PersistentKeepalive.
	Overrides map[string]string `json:"overrides,omitempty"`
	Keepalive string            `json:"keepalive"`
	// MaskMode limits searches to one I1 disguise: MaskQUIC or MaskWebRTC;
	// MaskAuto tries both.
	MaskMode string `json:"mask_mode,omitempty"`
}

// NewRecipe generates params for a profile.
func NewRecipe(profile, maskMode string, overrides map[string]string, d Domains) (Recipe, error) {
	p, ok := GetProfile(profile)
	if !ok {
		return Recipe{}, fmt.Errorf("неизвестный профиль %q", profile)
	}
	r := Recipe{Profile: p.Name, Params: p.Params(d), Keepalive: p.Keepalive, Overrides: overrides}
	return r.WithMaskMode(maskMode, d)
}

// WithProfile regenerates the params for another profile and keeps the user's
// choices.
func (r Recipe) WithProfile(profile string, d Domains) (Recipe, error) {
	return NewRecipe(profile, r.MaskMode, r.Overrides, d)
}

// WithMaskMode switches the disguise; a chosen mode applies right away.
func (r Recipe) WithMaskMode(mode string, d Domains) (Recipe, error) {
	if !ValidMaskMode(mode) {
		return r, fmt.Errorf("неизвестный режим маски %q", mode)
	}
	r.MaskMode = mode
	return r.settle(d), nil
}

// WithOverrides replaces the user's params (see ParseOverrides).
func (r Recipe) WithOverrides(ov map[string]string, d Domains) Recipe {
	r.Overrides = ov
	return r.settle(d)
}

// pinned reports whether the I1 is not ours to change: it was set by the user
// or came with an imported config.
func (r Recipe) pinned() bool {
	_, own := r.Overrides["i1"]
	return own || r.Profile == ProfileImported
}

// settle makes the generated disguise match a chosen mask mode.
func (r Recipe) settle(d Domains) Recipe {
	if r.MaskMode != MaskAuto && !r.pinned() && MaskKind(r.Params["i1"]) != r.MaskMode {
		r.Params = applyMask(r.Params, r.MaskMode, d)
	}
	return r
}

// fresh regenerates the disguise in the same style: a QUIC mask for another
// random site, or a new WebRTC call.
func (r Recipe) fresh(d Domains) Recipe {
	if kind := MaskKind(r.Params["i1"]); kind != "" && !r.pinned() {
		r.Params = applyMask(r.Params, kind, d)
	}
	return r
}

// variants returns the recipes a search tries in turn: in the auto mask mode
// the current disguise and then the other one (QUIC ↔ WebRTC), else just one.
func (r Recipe) variants(d Domains) []Recipe {
	r = r.settle(d)
	out := []Recipe{r}
	if r.MaskMode != MaskAuto || r.pinned() {
		return out
	}
	other := r
	switch MaskKind(r.Params["i1"]) {
	case MaskQUIC:
		other.Params = applyMask(r.Params, MaskWebRTC, d)
	case MaskWebRTC:
		other.Params = applyMask(r.Params, MaskQUIC, d)
	default:
		return out
	}
	return append(out, other)
}

// Candidates pairs endpoints with the recipe. The first one gets it as is,
// the others a fresh disguise each, so one scan tries many sites.
func (r Recipe) Candidates(endpoints []string, d Domains) []Candidate {
	out := make([]Candidate, 0, len(endpoints))
	for i, ep := range endpoints {
		c := r
		if i > 0 {
			c = r.fresh(d)
		}
		out = append(out, Candidate{Endpoint: ep, Profile: c.Profile, Mask: c.Mask(), Recipe: c})
	}
	return out
}

// Effective returns the params and keepalive that go on the wire.
func (r Recipe) Effective() (params map[string]string, keepalive string) {
	params, keepalive = map[string]string{}, r.Keepalive
	maps.Copy(params, r.Params)
	for k, v := range r.Overrides {
		switch {
		case k == "keepalive":
			if v != "" {
				keepalive = v
			}
		case v == "":
			delete(params, k)
		default:
			params[k] = v
		}
	}
	return params, keepalive
}

// Mask is a short label of the disguise in effect (see MaskLabel).
func (r Recipe) Mask() string {
	p, _ := r.Effective()
	return MaskLabel(p["i1"])
}

// Config builds the config of a tunnel with this recipe. Both the scanner and
// the real tunnel run exactly this.
func (r Recipe) Config(id Identity, endpoint string, mtu int) *awgconf.Config {
	params, ka := r.Effective()
	cfg := buildConfig(id, endpoint, params, ka, mtu)
	cfg.DropServerSide()
	return cfg
}

// ParseOverrides checks params typed by the user (names as in a .conf file or
// UAPI keys). server lists those WARP cannot use; they are kept but ignored.
func ParseOverrides(in map[string]string) (ov map[string]string, server []string, err error) {
	ov = map[string]string{}
	for k, v := range in {
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if k == "keepalive" {
			ov[k] = v
			continue
		}
		prm, ok := awgconf.LookupParam(k)
		if !ok {
			return nil, nil, fmt.Errorf("неизвестный параметр %q", k)
		}
		if v != "" {
			if err := awgconf.ValidateParam(prm.UAPI, v); err != nil {
				return nil, nil, err
			}
		}
		if prm.ServerSide {
			server = append(server, prm.Conf)
		}
		ov[prm.UAPI] = v
	}
	sort.Strings(server)
	return ov, server, nil
}
