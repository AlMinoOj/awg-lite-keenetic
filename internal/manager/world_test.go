package manager

import (
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/health"
	"awg-lite/internal/pkt"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

func init() { log.SetOutput(io.Discard) }

// world stands in for the kernel, the network and Cloudflare.
type world struct {
	state string // the settings file

	mu       sync.Mutex
	devs     map[string]*fakeDev // by interface; like a real name, one at a time
	openErrs int                 // how many opens still fail
	opens    int
	// passes tells whether a device with this config, on its n-th local port
	// (from 0), gets through.
	passes    func(cfg *awgconf.Config, port int) bool
	onPing    func()
	applyErrs int             // how many applies still fail
	rtt       time.Duration   // of a ping
	present   map[string]bool // devices made by others
	addrErr   error
	noDNS     bool // server.* cannot be looked up
	noWAN     bool // the provider is down
	wanAsked  int
	gateway   string        // interface of the default route
	measuring chan struct{} // if set, a speed test lasts until it is closed
	slowDNS   string        // endpoints that begin like this take a minute to look up
}

type fakeDev struct {
	w       *world
	iface   string
	cfg     *awgconf.Config
	port    int
	applies int
	hs      time.Time
	addrs   []netip.Prefix
	rx, tx  uint64
}

func (w *world) open(iface string, cfg *awgconf.Config, _ uint32, eps map[int]string) (device, error) {
	w.mu.Lock()
	w.opens++
	if w.openErrs > 0 {
		w.openErrs--
		w.mu.Unlock()
		return nil, errors.New("endpoint: no such host")
	}
	if w.devs[iface] != nil {
		w.mu.Unlock()
		return nil, errors.New("device busy")
	}
	if len(eps) != len(cfg.Peers) {
		w.mu.Unlock()
		return nil, errors.New("endpoints were not resolved")
	}
	d := &fakeDev{w: w, iface: iface, cfg: cfg}
	w.devs[iface] = d
	d.shake()
	w.mu.Unlock()
	time.Sleep(5 * time.Millisecond) // widen the window for overlapping commands
	return d, nil
}

func (w *world) resolve(ctx context.Context, cfg *awgconf.Config) (map[int]string, error) {
	w.mu.Lock()
	slow := w.slowDNS
	w.mu.Unlock()
	if slow != "" && strings.HasPrefix(cfg.Peers[0].Endpoint, slow) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Minute):
		}
	}
	eps := map[int]string{}
	for i, p := range cfg.Peers {
		if strings.Contains(p.Endpoint, "invalid") {
			return nil, errors.New("no such host")
		}
		if strings.HasPrefix(p.Endpoint, "server.") {
			w.mu.Lock()
			gone := w.noDNS
			w.mu.Unlock()
			if gone {
				return nil, errors.New("no DNS")
			}
			eps[i] = epOld
			continue
		}
		ep, err := engine.ResolveEndpoint(context.Background(), p.Endpoint) // an address: no lookup
		if err != nil {
			return nil, err
		}
		eps[i] = ep
	}
	return eps, nil
}

func (w *world) online(context.Context, uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.wanAsked++
	return !w.noWAN
}

func (w *world) exitIP(_ context.Context, iface string) (string, error) {
	if d := w.dev(iface); d.w == nil || !w.passes(d.cfg, d.port) {
		return "", errors.New("no answer")
	}
	return "198.51.100.7", nil
}

func (w *world) speed(ctx context.Context, iface string, up bool) (float64, error) {
	w.mu.Lock()
	wait := w.measuring
	w.mu.Unlock()
	if wait != nil {
		<-wait
	}
	return 42, ctx.Err()
}

func (w *world) route() (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.gateway, nil
}

func (w *world) exists(iface string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.devs[iface] != nil || w.present[iface]
}

func (w *world) setAddrs(iface string, addrs []netip.Prefix) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.addrErr != nil {
		return w.addrErr
	}
	if d := w.devs[iface]; d != nil {
		d.addrs = addrs
	}
	return nil
}

func (d *fakeDev) shake() {
	if d.w.passes(d.cfg, d.port) {
		d.hs = time.Now().Add(time.Millisecond) // the clock may be too coarse to tell it from "since"
	}
}

func (d *fakeDev) LastHandshake() time.Time {
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	return d.hs
}

func (d *fakeDev) Stats() ([]engine.PeerStats, error) {
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	return []engine.PeerStats{{PublicKey: d.cfg.Peers[0].PublicKey, Endpoint: epOld, RxBytes: d.rx, TxBytes: d.tx}}, nil
}

func (d *fakeDev) Apply(cfg *awgconf.Config, _ uint32, eps map[int]string) error {
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	if d.w.applyErrs > 0 {
		d.w.applyErrs--
		return errors.New("apply failed")
	}
	if len(eps) != len(cfg.Peers) {
		return errors.New("endpoints were not resolved")
	}
	d.cfg = cfg
	d.applies++
	d.shake()
	return nil
}

func (d *fakeDev) Rebind() error {
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	d.port++
	return nil
}

func (d *fakeDev) Close() {
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	if d.w.devs[d.iface] == d {
		delete(d.w.devs, d.iface)
	}
}

func (w *world) ping(ctx context.Context, iface string, _, _ netip.Addr, count int, _, _ time.Duration) (pkt.PingResult, error) {
	time.Sleep(time.Millisecond)
	w.mu.Lock()
	hook, rtt := w.onPing, w.rtt
	d := w.devs[iface]
	ok := d != nil && w.passes(d.cfg, d.port)
	w.mu.Unlock()
	if hook != nil {
		hook()
	}
	r := pkt.PingResult{Sent: count}
	if ok {
		r.Recv = count
		for range count {
			r.RTTs = append(r.RTTs, rtt)
		}
	}
	return r, ctx.Err()
}

// scan passes a candidate exactly when a real device with its config would.
func (w *world) scan(_ context.Context, id warp.Identity, cs []warp.Candidate, o warp.ScanOptions) []warp.Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	var ok, bad []warp.Result
	for _, c := range cs {
		if w.passes(c.Recipe.Config(id, c.Endpoint, 1280), 0) {
			rtt := float64(w.rtt.Milliseconds())
			ok = append(ok, warp.Result{Candidate: c, OK: true, Slow: rtt > o.Limits.RTT, Handshake: 10, RTT: rtt})
		} else {
			bad = append(bad, warp.Result{Candidate: c, Loss: 1})
		}
	}
	return append(ok, bad...)
}

func (w *world) dev(iface string) fakeDev {
	w.mu.Lock()
	defer w.mu.Unlock()
	if d := w.devs[iface]; d != nil {
		return *d
	}
	return fakeDev{}
}

func (w *world) set(fn func()) { w.mu.Lock(); defer w.mu.Unlock(); fn() }

func always(*awgconf.Config, int) bool { return true }

// only passes traffic through one endpoint.
func only(ep string) func(*awgconf.Config, int) bool {
	return func(c *awgconf.Config, _ int) bool { return c.Peers[0].Endpoint == ep }
}

const (
	epOld  = "127.0.0.1:9"
	epNew  = "127.0.0.2:9" // remembered as good, so a search finds it
	epUser = "127.0.0.3:9"
)

func newWorld(t *testing.T) (*Manager, *world) {
	t.Helper()
	state := filepath.Join(t.TempDir(), "state.json")
	st, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{state: state, devs: map[string]*fakeDev{}, passes: always, gateway: "ppp0", rtt: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	m := newManager(ctx, st)
	m.net = network{open: w.open, resolve: w.resolve, exists: w.exists, setAddrs: w.setAddrs, online: w.online, route: w.route, exitIP: w.exitIP, speed: w.speed}
	m.probe = health.Prober{Ping: w.ping, Lookup: engine.LookupIPv4, Hold: time.Millisecond}
	m.find = &warp.Finder{Scan: w.scan, Register: func(context.Context, warp.APIOptions, func(string, ...any)) (*warp.Account, error) {
		return &warp.Account{ID: "acc", PrivateKey: testKey(t), PeerKey: warp.PeerPublicKey, AddrV4: "172.16.0.2"}, nil
	}}
	m.time = timing{grace: 20 * time.Millisecond, port: 5 * time.Millisecond, retry: []time.Duration{10 * time.Millisecond}, traffic: 10 * time.Millisecond}
	_ = st.Update(func(s *store.State) error {
		s.Settings.IntervalSec, s.Settings.CooldownSec = 0, 0 // check without pauses
		return nil
	})
	t.Cleanup(func() { cancel(); m.StopAll() })
	return m, w
}

func testKey(t *testing.T) string {
	priv, _, err := warp.GenKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func putWarp(t *testing.T, m *Manager, enabled bool) *store.Tunnel {
	t.Helper()
	r, err := warp.NewRecipe("awg3.1", warp.MaskAuto, map[string]string{"jc": "5"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tun := &store.Tunnel{ID: "t1", Name: "one", Iface: "awg0", Kind: "warp", Enabled: enabled, Monitor: true, AutoHeal: true, MTU: 1280,
		Warp: &store.WarpInfo{
			Account: warp.Account{PrivateKey: testKey(t), PeerKey: warp.PeerPublicKey, AddrV4: "172.16.0.2"},
			Recipe:  r, Endpoint: epOld, GoodEndpoints: []string{epNew},
		}}
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	return tun
}

func started(t *testing.T, m *Manager) {
	t.Helper()
	putWarp(t, m, true)
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
}

func stored(t *testing.T, m *Manager) *store.Tunnel {
	t.Helper()
	tun, ok := m.st.Tunnel("t1")
	if !ok {
		t.Fatal("the tunnel is gone")
	}
	return tun
}

func view(m *Manager) TunnelView {
	for _, v := range m.Views() {
		if v.ID == "t1" {
			return v
		}
	}
	return TunnelView{Status: "gone"}
}

func eventually(t *testing.T, m *Manager, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if cond() {
			return
		}
	}
	v := view(m)
	t.Fatalf("never happened: %s\nstatus %q, error %q, stage %q\n%s", what, v.Status, v.Error, v.HealStage, strings.Join(messages(m), "\n"))
}

func messages(m *Manager) (out []string) {
	for _, e := range m.Events() {
		out = append(out, e.Msg)
	}
	return out
}

func logged(m *Manager, part string) (n int) {
	for _, s := range messages(m) {
		if strings.Contains(s, part) {
			n++
		}
	}
	return n
}
