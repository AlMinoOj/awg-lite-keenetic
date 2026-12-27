package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/memtun"
	"awg-lite/internal/store"
)

func TestFailedStartIsRetried(t *testing.T) {
	m, w := newWorld(t)
	putWarp(t, m, true)
	w.openErrs = 3
	if err := m.Start("t1"); err == nil {
		t.Fatal("the first start should fail")
	}
	if v := view(m); v.Status != "error" || v.Error == "" {
		t.Fatalf("status %q, error %q", v.Status, v.Error)
	}
	eventually(t, m, "the tunnel comes up", func() bool { return view(m).Status == "up" })
	w.set(func() {
		if w.opens != 4 {
			t.Fatalf("%d opens, want 4", w.opens)
		}
	})
}

func TestDisablingCancelsRetry(t *testing.T) {
	m, w := newWorld(t)
	m.time.retry = []time.Duration{50 * time.Millisecond}
	putWarp(t, m, true)
	w.openErrs = 1
	_ = m.Start("t1")
	if err := m.SetEnabled("t1", false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if w.set(func() {
		if w.opens != 1 {
			t.Fatalf("%d opens: a switched-off tunnel came back", w.opens)
		}
	}); view(m).Status != "down" {
		t.Fatalf("status %q", view(m).Status)
	}
}

func TestOverlappingCommands(t *testing.T) {
	m, w := newWorld(t)
	putWarp(t, m, true)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			switch i % 3 {
			case 0:
				err = m.Restart("t1")
			case 1:
				err = m.SetEnabled("t1", true)
			case 2:
				_, err = m.Update("t1", TunnelPatch{Overrides: map[string]string{"jc": "6"}})
			}
			if err != nil {
				t.Errorf("command %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if s := view(m).Status; s != "up" {
		t.Fatalf("status %q", s)
	}
	if err := m.Delete("t1"); err != nil {
		t.Fatal(err)
	}
	w.set(func() {
		if len(w.devs) != 0 {
			t.Fatal("a device was left running without an owner")
		}
	})
	if m.Delete("t1") == nil || m.Start("t1") == nil || m.Heal("t1") == nil {
		t.Fatal("a deleted tunnel still accepts commands")
	}
}

func TestRestartNeedsEnabledTunnel(t *testing.T) {
	m, w := newWorld(t)
	putWarp(t, m, false)
	if err := m.Restart("t1"); err == nil || w.opens != 0 {
		t.Fatalf("err %v, %d opens", err, w.opens)
	}
}

func TestUpdateReappliesOnlyRealChanges(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	name, same := "two", epOld
	if _, err := m.Update("t1", TunnelPatch{Name: &name, Endpoint: &same, Overrides: map[string]string{"jc": " 5 "}}); err != nil {
		t.Fatal(err)
	}
	if n := w.dev("awg0").applies; n != 0 || stored(t, m).Name != "two" {
		t.Fatalf("a rename reconnected the tunnel %d times; name %q", n, stored(t, m).Name)
	}
	if _, err := m.Update("t1", TunnelPatch{Overrides: map[string]string{"jc": "6"}}); err != nil {
		t.Fatal(err)
	}
	if d := w.dev("awg0"); d.applies != 1 || d.cfg.Interface.AWG["jc"] != "6" {
		t.Fatalf("a changed parameter: %d applies, jc %s", d.applies, d.cfg.Interface.AWG["jc"])
	}
	webrtc, p30 := "webrtc", "awg3.0"
	if _, err := m.Update("t1", TunnelPatch{MaskMode: &webrtc, Profile: &p30}); err != nil {
		t.Fatal(err)
	}
	if v := view(m); v.Mask != "WebRTC" || v.Warp.Profile != "awg3.0" || v.Effective["jc"] != "6" {
		t.Fatalf("mask %q, profile %q, jc %q", v.Mask, v.Warp.Profile, v.Effective["jc"])
	}
}

func TestAddressFollowsEdit(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	edit := func(jc string) {
		t.Helper()
		if _, err := m.Update("t1", TunnelPatch{Overrides: map[string]string{"jc": jc}}); err != nil {
			t.Fatal(err)
		}
	}
	edit("6")
	if a := w.dev("awg0").addrs; len(a) != 1 || a[0].String() != "172.16.0.2/32" {
		t.Fatalf("addresses %v", a)
	}
	w.set(func() { w.addrErr = errors.New("no permission") })
	edit("7")
	if logged(m, "no permission") != 1 {
		t.Fatalf("a lost address is not reported: %v", messages(m))
	}
}

func TestNewTunnelsGetFreeNames(t *testing.T) {
	m, w := newWorld(t)
	putWarp(t, m, false) // awg0
	w.present = map[string]bool{"awg1": true}
	a, freeA := m.reserveIface()
	b, freeB := m.reserveIface()
	if a != "awg2" || b != "awg3" {
		t.Fatalf("%s, %s", a, b)
	}
	freeA()
	freeB()
	if c, _ := m.reserveIface(); c != "awg2" {
		t.Fatalf("%s after the first was given back", c)
	}
}

func TestBadEditIsNotSaved(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	str := func(s string) *string { return &s }
	mtu := 9000
	for name, p := range map[string]TunnelPatch{
		"no port":         {Endpoint: str("162.159.192.1")},
		"port 0":          {Endpoint: str("162.159.192.1:0")},
		"port 99999":      {Endpoint: str("162.159.192.1:99999")},
		"port x":          {Endpoint: str("162.159.192.1:x")},
		"unknown param":   {Overrides: map[string]string{"nope": "1"}},
		"bad value":       {Overrides: map[string]string{"jc": "many"}},
		"unknown mode":    {MaskMode: str("dns")},
		"unknown profile": {Profile: str("awg9")},
		"MTU":             {MTU: &mtu},
		"DNS":             {DNS: str("ya.ru")},
	} {
		p.Name = str("renamed")
		if _, err := m.Update("t1", p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if tun := stored(t, m); tun.Name != "one" || tun.Warp.Endpoint != epOld || w.dev("awg0").applies != 0 {
		t.Fatalf("a rejected edit left traces: %q %s", tun.Name, tun.Warp.Endpoint)
	}
}

// Saving again after a failed apply must reach the device.
func TestRefusedEditIsAppliedLater(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	edit := TunnelPatch{Overrides: map[string]string{"jc": "9"}}
	w.set(func() { w.applyErrs = 1 })
	if _, err := m.Update("t1", edit); err == nil {
		t.Fatal("the failure was hidden")
	}
	if _, err := m.Update("t1", edit); err != nil {
		t.Fatal(err)
	}
	if jc := w.dev("awg0").cfg.Interface.AWG["jc"]; jc != "9" {
		t.Fatalf("saved, but the device still has jc %s", jc)
	}
}

func TestEditWithoutDNSIsNotSaved(t *testing.T) {
	m, _ := newWorld(t)
	tun := putWarp(t, m, true)
	cfg, _ := EffectiveConfig(tun)
	cfg.Peers[0].Endpoint = "no.such.invalid:9"
	tun.Kind, tun.Config, tun.Warp = "import", cfg, nil
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	next := cfg.Clone()
	next.Interface.AWG["jc"] = "9"
	text := next.Render()
	if _, err := m.Update("t1", TunnelPatch{Config: &text}); err == nil || stored(t, m).Config.Interface.AWG["jc"] == "9" {
		t.Fatalf("err %v", err)
	}
}

func TestImportedWarpKeepsItsMask(t *testing.T) {
	m, _ := newWorld(t)
	tun := putWarp(t, m, true)
	tun.Warp.Profile = "imported"
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	mode, prof := "webrtc", "awg3.0"
	if _, err := m.Update("t1", TunnelPatch{MaskMode: &mode}); err == nil {
		t.Fatal("mask mode accepted")
	}
	if _, err := m.Update("t1", TunnelPatch{Profile: &prof}); err == nil {
		t.Fatal("profile accepted")
	}
	if _, err := m.Update("t1", TunnelPatch{Overrides: map[string]string{"jc": "9"}}); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, m).Warp; got.Params["i1"] != tun.Warp.Params["i1"] {
		t.Fatal("the I1 changed")
	}
}

func TestReplaceImportedConfig(t *testing.T) {
	m, w := newWorld(t)
	w.passes = always
	conf := func(ep string) string {
		return "[Interface]\nPrivateKey = " + testKey(t) + "\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n[Peer]\nPublicKey = " + testKey(t) + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = " + ep + "\n"
	}
	tun, _, err := m.Import("imp", conf(epOld))
	if err != nil || tun.Kind != "import" {
		t.Fatalf("%+v, %v", tun, err)
	}
	next := conf(epUser)
	if _, err := m.Update(tun.ID, TunnelPatch{Config: &next}); err != nil {
		t.Fatal(err)
	}
	if ep := w.dev(tun.Iface).cfg.Peers[0].Endpoint; ep != epUser {
		t.Fatalf("the device still uses %s", ep)
	}
	next = strings.Replace(next, "Jc = 4", "MTU = 1300\nJc = 4", 1)
	n := w.dev(tun.Iface).applies
	if warns, err := m.Update(tun.ID, TunnelPatch{Config: &next}); err != nil || len(warns) != 1 || w.dev(tun.Iface).applies != n {
		t.Fatalf("only the MTU changed: warnings %v, err %v", warns, err)
	}
}

// The same life cycle on real AmneziaWG devices.
func TestRealDevice(t *testing.T) {
	m, _ := newWorld(t)
	m.net.open = func(ctx context.Context, iface string, cfg *awgconf.Config, fwmark uint32) (device, error) {
		return engine.Open(ctx, iface, memtun.New(1280), cfg, fwmark, nil, true)
	}
	started(t, m)
	ep := epUser
	if _, err := m.Update("t1", TunnelPatch{Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	if v := view(m); len(v.Peers) != 1 || v.Peers[0].Endpoint != epUser {
		t.Fatalf("%+v", v.Peers)
	}
	if err := m.Restart("t1"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetEnabled("t1", false); err != nil || view(m).Status != "down" {
		t.Fatalf("%v, status %q", err, view(m).Status)
	}
}

func TestStartAll(t *testing.T) {
	m, w := newWorld(t)
	for i, on := range []bool{true, false, true} {
		tun := putWarp(t, m, on)
		tun.ID, tun.Iface = fmt.Sprint("x", i), fmt.Sprint("awg", i)
		if err := m.st.PutTunnel(tun); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Delete("t1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("x0"); err != nil { // the user was faster
		t.Fatal(err)
	}
	if v := m.Views(); v[0].Status != "up" || v[1].Status != "down" || v[2].Status != "starting" {
		t.Fatalf("%s %s %s before their turn", v[0].Status, v[1].Status, v[2].Status)
	}
	m.StartAll()
	w.set(func() {
		if w.opens != 2 || w.devs["awg0"] == nil || w.devs["awg1"] != nil || w.devs["awg2"] == nil {
			t.Fatalf("%d opens, devices %v", w.opens, w.devs)
		}
	})
}

func TestListenAddressIsTried(t *testing.T) {
	m, _ := newWorld(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	// the panel had to open somewhere else than the settings say
	own, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	m.PanelOpened(own.Addr().String())
	s := m.st.Settings()
	for _, bad := range []string{busy.Addr().String(), "192.0.2.1:2223", "192.0.2.1:2299"} {
		s.Listen = bad
		if _, err := m.ChangeSettings(s); err == nil || m.st.Settings().Listen != ":2223" {
			t.Errorf("%s: err %v, saved %s", bad, err, m.st.Settings().Listen)
		}
	}
	s.Listen = own.Addr().String() // so its own port is not "busy"
	if warns, err := m.ChangeSettings(s); err != nil || len(warns) == 0 {
		t.Fatalf("%v %v", warns, err)
	}
}

func TestChangeSettings(t *testing.T) {
	m, _ := newWorld(t)
	s := store.Defaults()
	s.LossMaxPct, s.EventsMax, s.ProbeTarget = 0, 50, " ya.ru "
	for range 80 {
		m.logf("", "info", "x")
	}
	warns, err := m.ChangeSettings(s)
	if err != nil || len(warns) != 1 || m.st.Settings().LossMaxPct != 1 || m.st.Settings().ProbeTarget != "ya.ru" || len(m.Events()) != 50 {
		t.Fatalf("%v %v, loss %d, %d events", warns, err, m.st.Settings().LossMaxPct, len(m.Events()))
	}
	s.Listen = "2223"
	s.LossMaxPct = 40
	if _, err := m.ChangeSettings(s); err == nil || m.st.Settings().LossMaxPct != 1 {
		t.Fatalf("err %v, loss %d", err, m.st.Settings().LossMaxPct)
	}
}
