package manager

import (
	"context"
	"strings"
	"testing"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/warp"
)

func TestHealFindsAnotherEndpoint(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	eventually(t, m, "a good check", func() bool { return len(view(m).Samples) > 0 })
	w.set(func() { w.passes = only(epNew) })
	eventually(t, m, "healing", func() bool { return stored(t, m).Warp.Endpoint == epNew && view(m).Status == "up" })
	eventually(t, m, "good checks after it", func() bool { s := view(m).Samples; return !s[len(s)-1].Bad })
	tun := stored(t, m)
	want, err := EffectiveConfig(tun)
	if err != nil || w.dev("awg0").cfg.Render() != want.Render() {
		t.Fatal("the device does not run what is saved")
	}
	if want.Interface.AWG["jc"] != "5" || tun.Warp.GoodEndpoints[0] != epNew || tun.Warp.Account.PrivateKey == "acc" {
		t.Fatalf("jc %s, good %v", want.Interface.AWG["jc"], tun.Warp.GoodEndpoints)
	}
}

// Only a WebRTC mask passes: whatever the search tested must be what runs.
func TestHealSwitchesMask(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	w.set(func() {
		w.passes = func(c *awgconf.Config, _ int) bool { return warp.MaskKind(c.Interface.AWG["i1"]) == warp.MaskWebRTC }
	})
	eventually(t, m, "the mask changes", func() bool { v := view(m); return v.Mask == "WebRTC" && v.Status == "up" })
	eventually(t, m, "the tunnel works", func() bool { s := view(m).Samples; return !s[len(s)-1].Bad })
}

func TestHealByLocalPort(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	w.set(func() { w.passes = func(_ *awgconf.Config, port int) bool { return port >= 2 } })
	eventually(t, m, "a port that works", func() bool {
		return logged(m, "восстановлено, помогло: смена локального порта (2)") == 1
	})
	if ep := stored(t, m).Warp.Endpoint; ep != epOld {
		t.Fatalf("the endpoint changed to %s although a port was enough", ep)
	}
}

// The router's DNS may go through the very tunnel that is stuck.
func TestHealByLocalPortWithoutDNS(t *testing.T) {
	m, w := newWorld(t)
	tun := putWarp(t, m, true)
	cfg, _ := EffectiveConfig(tun)
	cfg.Peers[0].Endpoint = "no.such.invalid:9"
	tun.Kind, tun.Config, tun.Warp = "import", cfg, nil
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	w.passes = func(_ *awgconf.Config, port int) bool { return port >= 2 }
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	eventually(t, m, "a handshake", func() bool { return logged(m, "помогло: смена локального порта (2)") == 1 })
	if logged(m, "используется прежний адрес") != 1 {
		t.Fatalf("the DNS failure is not reported: %v", messages(m))
	}
}

// An edit during the first connection must not leave the new one without its
// port attempts.
func TestEditWhileConnecting(t *testing.T) {
	m, w := newWorld(t)
	m.time.grace = 100 * time.Millisecond
	tun := putWarp(t, m, true)
	tun.Monitor = false
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	w.passes = func(c *awgconf.Config, port int) bool { return c.Peers[0].Endpoint == epUser && port >= 2 }
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	ep := epUser
	if _, err := m.Update("t1", TunnelPatch{Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	eventually(t, m, "a handshake", func() bool {
		return logged(m, "рукопожатие получено, помогло: смена локального порта (2)") == 1
	})
}

// A check that was under way during an edit measured the old connection.
func TestLateCheckAfterEdit(t *testing.T) {
	m, w := newWorld(t)
	inPing, finish := make(chan struct{}), make(chan struct{})
	first := true
	w.onPing = func() {
		if first {
			first = false
			close(inPing)
			<-finish
		}
	}
	started(t, m)
	<-inPing
	ep := epUser
	if _, err := m.Update("t1", TunnelPatch{Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	w.set(func() { w.rtt = 100 * time.Millisecond }) // the new path is slower, and that is fine
	close(finish)
	eventually(t, m, "checks", func() bool { return len(view(m).Samples) > 10 })
	if logged(m, "деградация") != 0 || view(m).Samples[0].RTT != 100 {
		t.Fatalf("judged by the old connection: %v", messages(m))
	}
}

func TestHealGivesUpForNow(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	w.set(func() { w.passes = func(*awgconf.Config, int) bool { return false } })
	eventually(t, m, "the healing fails", func() bool { v := view(m); return v.Status == "degraded" && v.Error != "" })
	if ep := stored(t, m).Warp.Endpoint; ep != epOld {
		t.Fatalf("a failed healing changed the endpoint to %s", ep)
	}
	time.Sleep(50 * time.Millisecond)
	if n := logged(m, "самолечение: "); n != 1 {
		t.Fatalf("%d healings in a row without a pause", n)
	}
	w.set(func() { w.passes = always })
	eventually(t, m, "it recovers by itself", func() bool { v := view(m); return v.Status == "up" && v.Error == "" })
}

// Far from Cloudflare every endpoint is over the limit. Replacing one slow
// connection with another used to go on forever.
func TestSlowEverywhereIsNotReplacedForever(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	w.set(func() { w.rtt = 400 * time.Millisecond })
	eventually(t, m, "the healing gives up", func() bool { return logged(m, "замены быстрее нет") == 1 })
	time.Sleep(50 * time.Millisecond)
	if v := view(m); logged(m, "самолечение: ") != 1 || stored(t, m).Warp.Endpoint != epOld || v.Status != "degraded" {
		t.Fatalf("status %q\n%v", v.Status, messages(m))
	}
}

// But if the tunnel is dead, a slow connection is what the user needs.
func TestSlowReplacesDead(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	w.set(func() { w.rtt = 400 * time.Millisecond; w.passes = only(epNew) })
	eventually(t, m, "a slow endpoint is taken", func() bool { return stored(t, m).Warp.Endpoint == epNew })
	eventually(t, m, "and then left alone", func() bool { return logged(m, "замены быстрее нет") == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := logged(m, "самолечение: "); n != 2 || stored(t, m).Warp.Endpoint != epNew {
		t.Fatalf("%d healings\n%v", n, messages(m))
	}
}

// It was slow, healing gave up for a while, and then it died.
func TestSlowThenDeadIsHealedAtOnce(t *testing.T) {
	m, w := newWorld(t)
	started(t, m)
	w.set(func() { w.rtt = 400 * time.Millisecond })
	eventually(t, m, "the advice about slow connections", func() bool { return strings.Contains(view(m).Error, "замены быстрее нет") })
	w.set(func() { w.passes = only(epNew) })
	eventually(t, m, "a replacement", func() bool { return stored(t, m).Warp.Endpoint == epNew })
}

func TestNoHealingWhenSwitchedOff(t *testing.T) {
	m, w := newWorld(t)
	off := false
	putWarp(t, m, true)
	if _, err := m.Update("t1", TunnelPatch{AutoHeal: &off}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	w.set(func() { w.passes = only(epNew) })
	eventually(t, m, "degraded", func() bool { return view(m).Fails > 5 })
	if logged(m, "самолечение") != 0 || logged(m, "деградация") != 1 {
		t.Fatalf("%v", messages(m))
	}
	if _, err := m.Update("t1", TunnelPatch{Monitor: &off}); err != nil {
		t.Fatal(err)
	}
	eventually(t, m, "an unwatched tunnel is just up", func() bool { return view(m).Status == "up" })
}

// A port fixed in the config must not be moved, and the log must not claim it.
func TestFixedPortStays(t *testing.T) {
	m, w := newWorld(t)
	tun := putWarp(t, m, true)
	cfg, err := EffectiveConfig(tun)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Interface.ListenPort = 47113
	tun.Kind, tun.Config, tun.Warp = "import", cfg, nil
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	w.passes = func(*awgconf.Config, int) bool { return false }
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	eventually(t, m, "healing", func() bool {
		return logged(m, "не помогло: переподключение без смены порта") >= 2
	})
	if d := w.dev("awg0"); d.port != 0 || d.applies < 2 || logged(m, "смена локального порта") != 0 {
		t.Fatalf("port moved %d times, %d applies\n%v", d.port, d.applies, messages(m))
	}
}

// blockSearch makes the next search wait; release lets it succeed with epNew.
func blockSearch(m *Manager, w *world) (searching <-chan struct{}, release func()) {
	in, out := make(chan struct{}, 10), make(chan struct{})
	m.find.Scan = func(ctx context.Context, id warp.Identity, cs []warp.Candidate, o warp.ScanOptions) []warp.Result {
		in <- struct{}{}
		<-out
		return w.scan(ctx, id, cs, o)
	}
	return in, func() { close(out) }
}

func healing(t *testing.T) (m *Manager, w *world, release func()) {
	t.Helper()
	m, w = newWorld(t)
	searching, release := blockSearch(m, w)
	started(t, m)
	w.set(func() {
		w.passes = func(c *awgconf.Config, _ int) bool { ep := c.Peers[0].Endpoint; return ep == epNew || ep == epUser }
	})
	select {
	case <-searching:
	case <-time.After(5 * time.Second):
		t.Fatal("no search started")
	}
	if v := view(m); v.Status != "healing" || v.HealStage == "" {
		t.Fatalf("status %q, stage %q", v.Status, v.HealStage)
	}
	return m, w, release
}

func TestEditDuringHealingWins(t *testing.T) {
	m, w, release := healing(t)
	ep := epUser
	if _, err := m.Update("t1", TunnelPatch{Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	if s := view(m).Status; s != "up" {
		t.Fatalf("status %q right after the edit", s)
	}
	release()
	time.Sleep(50 * time.Millisecond)
	if got := stored(t, m).Warp.Endpoint; got != epUser || w.dev("awg0").cfg.Peers[0].Endpoint != epUser {
		t.Fatalf("the finished healing replaced the user's endpoint with %s", got)
	}
	if v := view(m); v.Status != "up" || v.Error != "" {
		t.Fatalf("status %q, error %q", v.Status, v.Error)
	}
}

func TestRenameDuringHealingIsKept(t *testing.T) {
	m, _, release := healing(t)
	name := "new name"
	if _, err := m.Update("t1", TunnelPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	release()
	eventually(t, m, "healing", func() bool { return stored(t, m).Warp.Endpoint == epNew })
	if got := stored(t, m).Name; got != name {
		t.Fatalf("name %q", got)
	}
}

// A mask mode that does not change the current packets still rules the search.
func TestMaskModeDuringHealingIsKept(t *testing.T) {
	m, _, release := healing(t)
	quic := "quic"
	if _, err := m.Update("t1", TunnelPatch{MaskMode: &quic}); err != nil {
		t.Fatal(err)
	}
	release()
	eventually(t, m, "healing", func() bool { return stored(t, m).Warp.Endpoint == epNew })
	if got := stored(t, m).Warp.MaskMode; got != quic {
		t.Fatalf("mask mode %q", got)
	}
}

func TestStopDuringHealing(t *testing.T) {
	for name, stop := range map[string]func(*Manager) error{
		"disable": func(m *Manager) error { return m.SetEnabled("t1", false) },
		"delete":  func(m *Manager) error { return m.Delete("t1") },
	} {
		t.Run(name, func(t *testing.T) {
			m, w, release := healing(t)
			if err := stop(m); err != nil {
				t.Fatal(err)
			}
			release()
			time.Sleep(50 * time.Millisecond)
			if tun, ok := m.st.Tunnel("t1"); ok != (name == "disable") || ok && (tun.Warp.Endpoint != epOld || view(m).Status != "down") {
				t.Fatalf("the healing went on: %v %+v", ok, tun)
			}
			if w.dev("awg0").w != nil {
				t.Fatal("a device is still running")
			}
		})
	}
}

// The connection is edited while a finished search waits for its turn.
func TestStaleResultIsNotSaved(t *testing.T) {
	m, _ := newWorld(t)
	putWarp(t, m, true)
	off := false
	if _, err := m.Update("t1", TunnelPatch{Monitor: &off}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	r, _ := m.runner("t1")
	s := r.session()
	w := r.begin(s, true)
	tun := stored(t, m)
	found := &warp.Found{Account: &tun.Warp.Account}
	found.Recipe, found.Endpoint = tun.Warp.Recipe, epNew
	ep := epUser
	if _, err := m.Update("t1", TunnelPatch{Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	if err := r.adopt(s, w, found); err == nil || stored(t, m).Warp.Endpoint != epUser {
		t.Fatalf("err %v, endpoint %s", err, stored(t, m).Warp.Endpoint)
	}
}

func TestManualHeal(t *testing.T) {
	m, _, release := healing(t)
	if err := m.Heal("t1"); err == nil {
		t.Fatal("a second healing started")
	}
	release()
	eventually(t, m, "healing", func() bool { return view(m).Status == "up" })
	if err := m.SetEnabled("t1", false); err != nil {
		t.Fatal(err)
	}
	if err := m.Heal("t1"); err == nil {
		t.Fatal("a stopped tunnel was healed")
	}
}

// A check that was under way when a healing began must not touch its status.
func TestLateCheckDoesNotHideHealing(t *testing.T) {
	m, w := newWorld(t)
	searching, release := blockSearch(m, w)
	inPing, finish := make(chan struct{}), make(chan struct{})
	first := true
	w.onPing = func() {
		if first { // only the monitor pings until the search begins
			first = false
			close(inPing)
			<-finish
		}
	}
	started(t, m)
	<-inPing
	w.set(func() { w.passes = only(epNew) })
	if err := m.Heal("t1"); err != nil {
		t.Fatal(err)
	}
	<-searching
	close(finish)
	time.Sleep(20 * time.Millisecond)
	if s := view(m).Status; s != "healing" {
		t.Fatalf("status %q while healing", s)
	}
	release()
	eventually(t, m, "healing", func() bool { return view(m).Status == "up" && stored(t, m).Warp.Endpoint == epNew })
}

func TestCreateWarp(t *testing.T) {
	m, w := newWorld(t)
	w.passes = func(c *awgconf.Config, _ int) bool { return c.Interface.AWG["rekey_timeout"] == "" } // only awg3.0
	id, err := m.CreateWarp("mine", "", "webrtc", map[string]string{"Jc": "7"})
	if err != nil {
		t.Fatal(err)
	}
	job := func() Job {
		for _, j := range m.Jobs() {
			if j.ID == id {
				return j
			}
		}
		return Job{}
	}
	eventually(t, m, "the job ends", func() bool { return job().Status != "running" })
	j := job()
	tun, ok := m.st.Tunnel(j.TunnelID)
	if j.Status != "done" || !ok || len(j.Results) == 0 || !j.Results[0].OK {
		t.Fatalf("%s %s, %d results", j.Status, j.Error, len(j.Results))
	}
	cfg, _ := EffectiveConfig(tun)
	if tun.Name != "mine" || tun.Warp.Profile != "awg3.0" || tun.Warp.MaskMode != "webrtc" || cfg.Interface.AWG["jc"] != "7" ||
		warp.MaskLabel(cfg.Interface.AWG["i1"]) != "WebRTC" || w.dev(tun.Iface).cfg.Render() != cfg.Render() {
		t.Fatalf("%+v", tun.Warp)
	}
	for _, bad := range [][2]string{{"nope", ""}, {"awg3.1", "dns"}} {
		if _, err := m.CreateWarp("", bad[0], bad[1], nil); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := m.CreateWarp("", "", "", map[string]string{"jc": "many"}); err == nil {
		t.Error("bad parameter accepted")
	}
}

func TestCancelCreateWarp(t *testing.T) {
	m, w := newWorld(t)
	searching, release := blockSearch(m, w)
	id, err := m.CreateWarp("", "auto", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	<-searching
	m.CancelJob(id)
	release()
	eventually(t, m, "the job ends", func() bool { return m.Jobs()[0].Status == "error" })
	if e := m.Jobs()[0].Error; e != "отменено" || len(m.st.Tunnels()) != 0 {
		t.Fatalf("error %q, %d tunnels", e, len(m.st.Tunnels()))
	}
}

func TestDiagnose(t *testing.T) {
	m, w := newWorld(t)
	w.passes = func(c *awgconf.Config, _ int) bool { return warp.MaskKind(c.Interface.AWG["i1"]) == warp.MaskWebRTC }
	var said []string
	say := func(s string) { said = append(said, s) }
	set := m.st.Settings()
	f, err := diagnose(m.ctx, set, "", m.probe, m.find, say)
	if err != nil || f.Mask != "WebRTC" {
		t.Fatalf("%v, %v", f, err)
	}
	text := strings.Join(said, "\n")
	for _, part := range []string{"регистрация аккаунта", "(QUIC)…", "(WebRTC)…", "работает"} {
		if !strings.Contains(text, part) {
			t.Errorf("%q is not in:\n%s", part, text)
		}
	}
	w.set(func() { w.passes = func(*awgconf.Config, int) bool { return false } })
	if _, err := diagnose(m.ctx, set, "awg3.0", m.probe, m.find, say); err == nil {
		t.Fatal("no error although nothing works")
	}
	if _, err := diagnose(m.ctx, set, "nope", m.probe, m.find, say); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if len(m.st.Tunnels()) != 0 {
		t.Fatal("the diagnosis made a tunnel")
	}
}
