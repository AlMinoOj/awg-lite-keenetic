package engine_test

import (
	"maps"
	"strings"
	"testing"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/memtun"
	"awg-lite/internal/warp"
)

func TestCheck(t *testing.T) {
	key := testConfig(t).Interface.PrivateKey
	for name, c := range map[string]struct {
		edit func(c *awgconf.Config, p map[string]string)
		want string // part of the error; "" = accepted
	}{
		"as generated":       {func(*awgconf.Config, map[string]string) {}, ""},
		"plain WireGuard":    {func(c *awgconf.Config, _ map[string]string) { c.Interface.AWG = nil }, ""},
		"fixed port":         {func(c *awgconf.Config, _ map[string]string) { c.Interface.ListenPort = 1 }, ""},
		"jmin over jmax":     {func(_ *awgconf.Config, p map[string]string) { p["jmin"], p["jmax"] = "200", "90" }, "jmin (200)"},
		"unknown tag":        {func(_ *awgconf.Config, p map[string]string) { p["i1"] = "<x 5>" }, "unknown tag <x>"},
		"odd bytes":          {func(_ *awgconf.Config, p map[string]string) { p["i1"] = "<b 0xabc>" }, "I1"},
		"same headers":       {func(_ *awgconf.Config, p map[string]string) { p["h1"], p["h2"] = "5-9", "7" }, "overlap"},
		"huge padding":       {func(_ *awgconf.Config, p map[string]string) { p["s1"] = "70000" }, "s1"},
		"short S with a key": {func(_ *awgconf.Config, p map[string]string) { p["header_protection_key"] = key }, "S1"},
		"endless junk":       {func(_ *awgconf.Config, p map[string]string) { p["jc"] = "4294967295" }, "Jc"},
		"giant junk":         {func(_ *awgconf.Config, p map[string]string) { p["jmax"] = "4000000000" }, "Jmax"},
		"junk that adds up":  {func(_ *awgconf.Config, p map[string]string) { p["jc"], p["jmax"] = "1000", "65000" }, "памят"},
		"large but possible": {func(_ *awgconf.Config, p map[string]string) { p["jc"], p["jmax"], p["s1"] = "50", "65500", "65100" }, ""},
		"giant tag":          {func(_ *awgconf.Config, p map[string]string) { p["i2"] = "<r 2000000000>" }, "I2"},
		"giant tags":         {func(_ *awgconf.Config, p map[string]string) { p["i2"] = "<r 60000><rc 60000>" }, "I2"},
		"endpoint by name":   {func(c *awgconf.Config, _ map[string]string) { c.Peers[0].Endpoint = "no.such.invalid:9" }, ""},
		"endpoint w/o port":  {func(c *awgconf.Config, _ map[string]string) { c.Peers[0].Endpoint = "1.2.3.4" }, "1.2.3.4"},
		"bad allowed IP":     {func(c *awgconf.Config, _ map[string]string) { c.Peers[0].AllowedIPs = []string{"10.0.0.0/40"} }, "allowed"},
	} {
		cfg := testConfig(t)
		cfg.Interface.AWG = maps.Clone(cfg.Interface.AWG)
		c.edit(cfg, cfg.Interface.AWG)
		err := engine.Check(cfg)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// What passes the check must be accepted by a real device, and the other way
// round: otherwise an edit could still break a running tunnel.
func TestCheckAgreesWithDevice(t *testing.T) {
	good := testConfig(t)
	eps := map[int]string{0: good.Peers[0].Endpoint}
	d, err := engine.Open("t", memtun.New(1280), good, 0, eps, true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, p := range warp.Profiles() {
		r, err := warp.NewRecipe(p.Name, warp.MaskAuto, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"": "", "jmin": "200", "i3": "<nope>", "h1": "4", "rekey_after_time": "0", "s4": "40"} {
			cfg := r.Config(warp.Identity{PrivateKey: good.Interface.PrivateKey, PeerKey: warp.PeerPublicKey, AddrV4: "172.16.0.2"}, eps[0], 1280)
			if k != "" {
				cfg.Interface.AWG[k] = v
			}
			if check, real := engine.Check(cfg), d.Apply(cfg, 0, eps); (check == nil) != (real == nil) {
				t.Errorf("%s, %s=%s: check %v, device %v", p.Name, k, v, check, real)
			}
		}
	}
}

func TestCheckIsQuick(t *testing.T) {
	cfg := testConfig(t)
	began := time.Now()
	for range 20 {
		if err := engine.Check(cfg); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(began) / 20; d > 100*time.Millisecond {
		t.Fatalf("%v each", d)
	}
}

func TestApplyNeedsAddresses(t *testing.T) {
	cfg := testConfig(t)
	if _, err := engine.Open("t", memtun.New(1280), cfg, 0, nil, true); err == nil {
		t.Fatal("a device without the server's address")
	}
}
