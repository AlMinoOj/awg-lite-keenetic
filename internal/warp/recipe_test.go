package warp

import (
	"maps"
	"testing"
)

func mustRecipe(t *testing.T, profile, mode string, ov map[string]string) Recipe {
	t.Helper()
	r, err := NewRecipe(profile, mode, ov, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// kinds returns the disguises in effect for I1 and I2.
func kinds(r Recipe) [2]string {
	p, _ := r.Effective()
	return [2]string{MaskKind(p["i1"]), MaskKind(p["i2"])}
}

func TestRecipeVariants(t *testing.T) {
	quic := mustRecipe(t, "awg3.1", MaskAuto, nil)
	vs := quic.variants(nil)
	if len(vs) != 2 || kinds(vs[0]) != [2]string{MaskQUIC, ""} || kinds(vs[1]) != [2]string{MaskWebRTC, MaskWebRTC} {
		t.Fatalf("auto from QUIC: %d variants", len(vs))
	}
	vs = vs[1].variants(nil)
	if len(vs) != 2 || kinds(vs[0])[0] != MaskWebRTC || kinds(vs[1]) != [2]string{MaskQUIC, ""} {
		t.Fatal("auto from WebRTC must fall back to QUIC without the WebRTC I2")
	}
	imported := quic
	imported.Profile = ProfileImported
	for name, r := range map[string]Recipe{
		"fixed mode": mustRecipe(t, "awg3.1", MaskQUIC, nil),
		"own i1":     mustRecipe(t, "awg3.1", MaskAuto, map[string]string{"i1": SigSIP}),
		"imported":   imported,
		"no mask":    mustRecipe(t, "wg", MaskAuto, nil),
	} {
		if n := len(r.variants(nil)); n != 1 {
			t.Errorf("%s: %d variants", name, n)
		}
	}
}

// The user's params always win, whatever disguise a search puts under them.
func TestRecipeOverridesWin(t *testing.T) {
	r := mustRecipe(t, "awg3.1", MaskAuto, map[string]string{"i2": SigSIP, "jc": "7", "rekey_timeout": "", "keepalive": "33"})
	for _, v := range append(r.variants(nil), r.fresh(nil), r.settle(nil)) {
		p, ka := v.Effective()
		if _, has := p["rekey_timeout"]; has || p["i2"] != SigSIP || p["jc"] != "7" || ka != "33" {
			t.Fatalf("%v %s", p, ka)
		}
		cfg := v.Config(Identity{}, "1.2.3.4:500", 0)
		if !maps.Equal(cfg.Interface.AWG, p) || cfg.Peers[0].PersistentKeepalive != ka {
			t.Fatal("the config differs from the effective params")
		}
	}
	// keepalive "" means "as in the profile"
	if _, ka := r.WithOverrides(map[string]string{"keepalive": ""}, nil).Effective(); ka != r.Keepalive {
		t.Fatalf("keepalive %q", ka)
	}
}

func TestRecipeMaskMode(t *testing.T) {
	r := mustRecipe(t, "awg3.1", MaskWebRTC, nil)
	if kinds(r) != [2]string{MaskWebRTC, MaskWebRTC} {
		t.Fatal("a chosen mode must apply at once")
	}
	if same, _ := r.WithMaskMode(MaskWebRTC, nil); same.Params["i1"] != r.Params["i1"] {
		t.Fatal("a matching disguise must not be regenerated")
	}
	if next, err := r.WithProfile("awg3.0", nil); err != nil || kinds(next)[0] != MaskWebRTC {
		t.Fatal("another profile must keep the chosen mode")
	}
	// the user's I1 hides the mode; removing it brings the mode back
	own := mustRecipe(t, "awg3.1", MaskWebRTC, map[string]string{"i1": SigSIP})
	if p, _ := own.Effective(); p["i1"] != SigSIP {
		t.Fatal("own I1 lost")
	}
	if kinds(own.WithOverrides(nil, nil))[0] != MaskWebRTC {
		t.Fatal("the mode must apply once the own I1 is gone")
	}
	if _, err := r.WithMaskMode("dns", nil); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := NewRecipe("nope", "", nil, nil); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestProfileI2ComesBack(t *testing.T) {
	r := mustRecipe(t, "awg3.1", MaskAuto, nil)
	i2 := r.Params["i2"]
	for _, step := range []string{MaskWebRTC, MaskQUIC} {
		r, _ = r.WithMaskMode(step, nil)
	}
	if i2 == "" || r.Params["i2"] != i2 {
		t.Fatalf("awg3.1 lost its I2 after WebRTC and back: %q, was %q", r.Params["i2"], i2)
	}
	r30, _ := mustRecipe(t, "awg3.0", MaskWebRTC, nil).WithMaskMode(MaskQUIC, nil)
	if _, has := r30.Params["i2"]; has {
		t.Fatal("awg3.0 has no I2 of its own")
	}
}

func TestCandidates(t *testing.T) {
	eps := []string{"1.1.1.1:1", "1.1.1.1:2", "1.1.1.1:3"}
	r := mustRecipe(t, "awg3.1", MaskAuto, nil)
	before := maps.Clone(r.Params)
	cs := r.Candidates(eps, nil)
	if len(cs) != 3 || cs[0].Recipe.Params["i1"] != r.Params["i1"] {
		t.Fatal("the first candidate must use the recipe as is")
	}
	if cs[1].Recipe.Params["i1"] == r.Params["i1"] || cs[1].Recipe.Params["jc"] != r.Params["jc"] {
		t.Fatal("a fresh disguise must replace I1 only")
	}
	if !maps.Equal(before, r.Params) {
		t.Fatal("the original recipe was modified")
	}
	for _, c := range cs {
		if c.Mask != c.Recipe.Mask() || c.Mask == "" {
			t.Fatalf("mask label %q", c.Mask)
		}
	}
	r.Profile = ProfileImported
	for _, c := range r.Candidates(eps, nil) {
		if c.Recipe.Params["i1"] != r.Params["i1"] {
			t.Fatal("the I1 of an imported config was replaced")
		}
	}
}

func TestParseOverrides(t *testing.T) {
	ov, server, err := ParseOverrides(map[string]string{" Jc ": " 5 ", "keepalive": "25", "": "x", "S1": "10", "i2": "", "HeaderProtectionKey": PeerPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(ov, map[string]string{"jc": "5", "keepalive": "25", "s1": "10", "i2": ""}) || len(server) != 2 {
		t.Fatalf("%v, server-side %v", ov, server)
	}
	for _, bad := range []map[string]string{{"nope": "1"}, {"jc": "many"}} {
		if _, _, err := ParseOverrides(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
