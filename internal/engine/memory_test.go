package engine_test

import (
	"math"
	"runtime"
	"runtime/debug"
	"testing"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/memtun"
	"awg-lite/internal/warp"
)

func testConfig(t *testing.T) *awgconf.Config {
	t.Helper()
	priv, _, err := warp.GenKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := warp.NewRecipe(warp.DefaultProfile, warp.MaskAuto, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r.Config(warp.Identity{PrivateKey: priv, PeerKey: warp.PeerPublicKey, AddrV4: "172.16.0.2"}, "127.0.0.1:9", 1280)
}

func heapMB() float64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

func TestMemoryLimitFollowsTunnels(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	t.Cleanup(func() { debug.SetMemoryLimit(math.MaxInt64) })
	limit := func() int64 { return debug.SetMemoryLimit(-1) >> 20 }
	engine.ManageMemory()
	want := func(mb int64, when string) {
		t.Helper()
		if limit() != mb {
			t.Fatalf("%s: limit %d MB, want %d", when, limit(), mb)
		}
	}
	want(48, "no tunnels")

	cfg := testConfig(t)
	open := func(cfg *awgconf.Config, quiet bool) (*engine.Device, error) {
		return engine.Open("t", memtun.New(1280), cfg, 0, map[int]string{0: cfg.Peers[0].Endpoint}, quiet)
	}
	before := heapMB()
	var devs []*engine.Device
	for range 3 {
		d, err := open(cfg, false)
		if err != nil {
			t.Fatal(err)
		}
		devs = append(devs, d)
	}
	want(336, "three tunnels")
	// what the limit is for: the library's buffers must fit with room to spare
	if per := (heapMB() - before) / 3; per > 40 {
		t.Fatalf("a tunnel holds %.0f MB at rest, little is left for traffic", per)
	} else {
		t.Logf("a tunnel holds %.1f MB", per)
	}

	scan, err := open(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	want(336, "a scanner's small device")
	scan.Close()

	bad := cfg.Clone()
	bad.Interface.AWG["jmin"], bad.Interface.AWG["jmax"] = "9", "5"
	if _, err := open(bad, false); err == nil {
		t.Fatal("no error")
	}
	want(336, "a failed start")

	for _, d := range devs {
		d.Close()
		d.Close() // must count once
	}
	want(48, "all stopped")
}
