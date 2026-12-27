package manager

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/memtun"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// fakeKernel stands in for the kernel: like a real interface name, a name can
// be open only once.
type fakeKernel struct {
	mu    sync.Mutex
	inUse map[string]bool
	fails int // how many opens still fail
	opens int
}

type fakeTun struct {
	*memtun.Tun
	once    sync.Once
	release func()
}

func (t *fakeTun) Close() error {
	t.once.Do(t.release)
	return t.Tun.Close()
}

func (k *fakeKernel) open(ctx context.Context, iface string, cfg *awgconf.Config, fwmark int) (*engine.Device, error) {
	k.mu.Lock()
	k.opens++
	if k.fails > 0 {
		k.fails--
		k.mu.Unlock()
		return nil, errors.New("endpoint: no such host")
	}
	if k.inUse[iface] {
		k.mu.Unlock()
		return nil, errors.New("device busy")
	}
	k.inUse[iface] = true
	k.mu.Unlock()
	time.Sleep(20 * time.Millisecond) // widen the window for overlapping starts
	t := &fakeTun{Tun: memtun.New(1280), release: func() {
		k.mu.Lock()
		delete(k.inUse, iface)
		k.mu.Unlock()
	}}
	return engine.Open(ctx, iface, t, cfg, fwmark, nil, true)
}

func (k *fakeKernel) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.opens
}

func newTestManager(t *testing.T) (*Manager, *fakeKernel) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := &fakeKernel{inUse: map[string]bool{}}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{st: st, ctx: ctx, rt: map[string]*runtime{}, jobs: map[string]*Job{}, eventsMax: 100, open: k.open}
	t.Cleanup(func() { cancel(); m.StopAll() })
	return m, k
}

func putWarp(t *testing.T, m *Manager, enabled bool) *store.Tunnel {
	t.Helper()
	priv, _, err := warp.GenKey()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := warp.GetProfile("awg3.1")
	tun := &store.Tunnel{ID: "t1", Name: "one", Iface: "awg0", Kind: "warp", Enabled: enabled, MTU: 1280, Warp: &store.WarpInfo{
		Account: warp.Account{PrivateKey: priv, PeerKey: warp.PeerPublicKey, AddrV4: "172.16.0.2"},
		Profile: p.Name, Params: p.Params(), Keepalive: p.Keepalive,
		Endpoint: "127.0.0.1:9", Overrides: map[string]string{"jc": "5"},
	}}
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	return tun
}

func status(m *Manager, id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.rt[id]; r != nil {
		return r.status
	}
	return "down"
}

func waitStatus(t *testing.T, m *Manager, id, want string) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if status(m, id) == want {
			return
		}
	}
	t.Fatalf("status %q, want %q", status(m, id), want)
}

func fastRetry(t *testing.T, d time.Duration) {
	old := startRetry
	startRetry = []time.Duration{d}
	t.Cleanup(func() { startRetry = old })
}

func applied(m *Manager) int {
	n := 0
	for _, e := range m.Events() {
		if strings.Contains(e.Msg, "настройки применены") {
			n++
		}
	}
	return n
}

func TestFailedStartIsRetried(t *testing.T) {
	fastRetry(t, 10*time.Millisecond)
	m, k := newTestManager(t)
	putWarp(t, m, true)
	k.fails = 3
	if err := m.Start("t1"); err == nil {
		t.Fatal("the first start should fail")
	}
	if s := status(m, "t1"); s != "error" {
		t.Fatalf("status %q", s)
	}
	waitStatus(t, m, "t1", "up")
	if k.count() != 4 {
		t.Fatalf("%d opens, want 4", k.count())
	}
}

func TestDisablingCancelsRetry(t *testing.T) {
	fastRetry(t, 50*time.Millisecond)
	m, k := newTestManager(t)
	putWarp(t, m, true)
	k.fails = 1
	_ = m.Start("t1")
	if err := m.SetEnabled("t1", false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if k.count() != 1 || status(m, "t1") != "down" {
		t.Fatalf("%d opens, status %q: a switched-off tunnel came back", k.count(), status(m, "t1"))
	}
}

func TestOverlappingStarts(t *testing.T) {
	m, k := newTestManager(t)
	putWarp(t, m, true)
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- m.Restart("t1") }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if status(m, "t1") != "up" {
		t.Fatalf("status %q", status(m, "t1"))
	}
	m.stop("t1")
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.inUse) != 0 {
		t.Fatal("a device was left running without an owner")
	}
}

func TestRestartNeedsEnabledTunnel(t *testing.T) {
	m, k := newTestManager(t)
	putWarp(t, m, false)
	if err := m.Restart("t1"); err == nil || k.count() != 0 {
		t.Fatalf("err %v, %d opens", err, k.count())
	}
}

func TestUpdateReappliesOnlyRealChanges(t *testing.T) {
	m, _ := newTestManager(t)
	putWarp(t, m, true)
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	name, same := "two", "127.0.0.1:9"
	if _, err := m.Update("t1", TunnelPatch{Name: &name, Endpoint: &same, Overrides: map[string]string{"jc": " 5 "}}); err != nil {
		t.Fatal(err)
	}
	if n := applied(m); n != 0 {
		t.Fatal("a rename reconnected the tunnel")
	}
	if tun, _ := m.st.Tunnel("t1"); tun.Name != "two" {
		t.Fatalf("name %q", tun.Name)
	}
	if _, err := m.Update("t1", TunnelPatch{Overrides: map[string]string{"jc": "6"}}); err != nil {
		t.Fatal(err)
	}
	if n := applied(m); n != 1 {
		t.Fatalf("a changed parameter was applied %d times", n)
	}
}

func TestBadEndpointIsNotSaved(t *testing.T) {
	m, _ := newTestManager(t)
	putWarp(t, m, true)
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{"162.159.192.1", "162.159.192.1:0", "162.159.192.1:99999", "162.159.192.1:x"} {
		if _, err := m.Update("t1", TunnelPatch{Endpoint: &ep}); err == nil {
			t.Fatalf("%s accepted", ep)
		}
		if tun, _ := m.st.Tunnel("t1"); tun.Warp.Endpoint != "127.0.0.1:9" {
			t.Fatalf("%s was saved", tun.Warp.Endpoint)
		}
	}
}

func TestRotatePortKeepsConfiguredPort(t *testing.T) {
	m, _ := newTestManager(t)
	tun := putWarp(t, m, true)
	cfg, err := EffectiveConfig(tun)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{0, 47113} {
		c := cfg.Clone()
		c.Interface.ListenPort = port
		if err := m.st.PutTunnel(&store.Tunnel{ID: "t2", Name: "fixed", Iface: "awg1", Kind: "import", Enabled: true, Config: c}); err != nil {
			t.Fatal(err)
		}
		if err := m.Start("t2"); err != nil {
			t.Fatal(err)
		}
		moved, err := m.rotatePort(m.ctx, "t2")
		if err != nil || moved != (port == 0) {
			t.Fatalf("ListenPort %d: moved %v, err %v", port, moved, err)
		}
	}
}

func TestStoreWarpAfterStop(t *testing.T) {
	m, _ := newTestManager(t)
	putWarp(t, m, true)
	ctx, cancel := context.WithCancel(m.ctx)
	if err := m.Delete("t1"); err != nil {
		t.Fatal(err)
	}
	cancel() // what stop does to a running heal
	res := []warp.Result{{Candidate: warp.Candidate{Endpoint: "127.0.0.1:10"}, OK: true}}
	if m.storeWarp(ctx, "t1", nil, "awg3.1", nil, "", res, "x") != nil {
		t.Fatal("healing applied to a deleted tunnel")
	}
	if _, ok := m.st.Tunnel("t1"); ok {
		t.Fatal("healing brought a deleted tunnel back")
	}
}

func TestCandidatesKeepImportedMask(t *testing.T) {
	p, _ := warp.GetProfile("awg3.1")
	params := p.Params()
	changed := func(profile string) bool {
		for _, c := range candidates([]string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"}, "", 0, nil, profile, params, "25", false) {
			if c.Params["i1"] != params["i1"] {
				return true
			}
		}
		return false
	}
	if changed("imported") {
		t.Fatal("the I1 of an imported config was replaced")
	}
	if !changed("awg3.1") {
		t.Fatal("a generated I1 should vary between candidates")
	}
}
