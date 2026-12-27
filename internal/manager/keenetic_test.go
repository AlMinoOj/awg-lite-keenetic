package manager

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"awg-lite/internal/keenetic"
)

// firmware is a router whose OpkgTun0 belongs to firc; it creates devices for
// new records.
type firmware struct {
	mu     sync.Mutex
	recs   map[string]map[string]any
	posts  int
	silent bool // still booting
}

func withFirmware(t *testing.T, m *Manager, w *world) *firmware {
	t.Helper()
	f, open := newFirmware(t, m, w)
	if open(); !m.kn.Enabled() {
		t.Fatal("the firmware was not found")
	}
	return f
}

func newFirmware(t *testing.T, m *Manager, w *world) (f *firmware, open func()) {
	t.Helper()
	f = &firmware{recs: map[string]map[string]any{"OpkgTun0": {"description": "firc:x", "up": true}}}
	w.present = map[string]bool{"opkgtun0": true}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case f.silent:
			rw.WriteHeader(http.StatusServiceUnavailable)
		case r.Method == http.MethodPost:
			f.posts++
			var cmds []map[string]map[string]any
			_ = json.NewDecoder(r.Body).Decode(&cmds)
			for _, c := range cmds {
				i := c["interface"]
				if i == nil {
					continue
				}
				name := i["name"].(string)
				dev := strings.ToLower(name)
				if i["no"] == true {
					delete(f.recs, name)
				} else {
					if f.recs[name] == nil {
						f.recs[name] = map[string]any{}
					}
					for k, v := range i {
						f.recs[name][k] = v
					}
				}
				w.set(func() { w.present[dev] = f.recs[name] != nil })
			}
			_, _ = io.WriteString(rw, "[]")
		case strings.HasSuffix(r.URL.Path, "version"):
			_, _ = io.WriteString(rw, `{"release":"5"}`)
		case strings.HasSuffix(r.URL.Path, "interface"):
			_ = json.NewEncoder(rw).Encode(f.recs)
		default:
			_, _ = io.WriteString(rw, "[]")
		}
	}))
	t.Cleanup(srv.Close)
	return f, func() {
		m.kn = keenetic.OpenAt(m.ctx, srv.URL+"/", keenetic.System{Exists: m.net.exists, SetAddrs: m.net.setAddrs})
	}
}

func (f *firmware) rec(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.recs[name])
}

func TestTunnelLifeInFirmware(t *testing.T) {
	m, w := newWorld(t)
	f := withFirmware(t, m, w)
	tun := putWarp(t, m, true)
	m.Migrate() // awg0 → the first number firc has not taken
	if got := stored(t, m).Iface; got != "opkgtun1" {
		t.Fatalf("moved to %s", got)
	}
	if err := m.Start("t1"); err != nil {
		t.Fatal(err)
	}
	if r := f.rec("OpkgTun1"); r["description"] != tun.Name || r["up"] != true || w.dev("opkgtun1").w == nil {
		t.Fatalf("record %v", r)
	}
	if v := view(m); v.NDM != "OpkgTun1" {
		t.Fatalf("the panel shows %q", v.NDM)
	}
	name := "Germany"
	if _, err := m.Update("t1", TunnelPatch{Name: &name}); err != nil || f.rec("OpkgTun1")["description"] != name {
		t.Fatalf("%v %v", err, f.rec("OpkgTun1"))
	}
	if err := m.SetEnabled("t1", false); err != nil || f.rec("OpkgTun1")["up"] != false {
		t.Fatalf("%v %v", err, f.rec("OpkgTun1"))
	}
	if iface, _ := m.reserveIface(); iface != "opkgtun2" {
		t.Fatalf("a new tunnel would get %s", iface)
	}
	if err := m.Delete("t1"); err != nil || f.rec("OpkgTun1") != nil {
		t.Fatalf("%v %v", err, f.rec("OpkgTun1"))
	}
	if f.rec("OpkgTun0")["up"] != true {
		t.Fatal("firc's record was changed")
	}
}

func TestForeignInterfaceIsNotOpened(t *testing.T) {
	m, w := newWorld(t)
	m.time.retry = []time.Duration{time.Hour} // a retry would show as "starting" for a moment
	f := withFirmware(t, m, w)
	tun := putWarp(t, m, true)
	tun.Iface = "opkgtun0"
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("t1"); err == nil || w.opens != 0 {
		t.Fatalf("err %v, %d opens of somebody else's device", err, w.opens)
	}
	if v := view(m); v.Status != "error" || !strings.Contains(v.Error, "занят") {
		t.Fatalf("status %q, error %q", v.Status, v.Error)
	}
	if err := m.SetEnabled("t1", false); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("t1"); err != nil {
		t.Fatal(err)
	}
	if f.posts != 0 {
		t.Fatalf("the firmware was given %d commands", f.posts)
	}
}

func TestSecretsStayOut(t *testing.T) {
	m, _ := newWorld(t)
	tun := putWarp(t, m, false)
	cfg, _ := EffectiveConfig(tun)
	cfg.Interface.AWG["header_protection_key"] = testKey(t)
	cfg.Peers[0].PresharedKey = testKey(t)
	secrets := []string{cfg.Interface.AWG["header_protection_key"], cfg.Peers[0].PresharedKey, cfg.Interface.PrivateKey}
	tun.Kind, tun.Config, tun.Warp = "import", cfg, nil
	if err := m.st.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m.Views())
	for i, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Errorf("secret %d is sent to the panel", i)
		}
	}
	if conf, err := m.ExportConf("t1"); err != nil || !strings.Contains(conf, secrets[0]) {
		t.Fatalf("the exported config must be complete: %v", err)
	}
}

// The firmware answers only after a tunnel has started without it: the tunnel
// is registered then, and one on firc's interface is taken off it.
func TestLateFirmware(t *testing.T) {
	m, w := newWorld(t)
	m.time.retry = []time.Duration{time.Hour} // a retry would show as "starting" for a moment
	f, open := newFirmware(t, m, w)
	f.silent = true
	for _, x := range [][2]string{{"t3", "awg5"}, {"t2", "opkgtun1"}, {"t1", "opkgtun0"}} {
		tun := putWarp(t, m, true)
		tun.ID, tun.Iface = x[0], x[1]
		if err := m.st.PutTunnel(tun); err != nil {
			t.Fatal(err)
		}
	}
	m.StartAll() // m.kn is nil: started without the firmware
	w.set(func() {
		if w.opens != 3 {
			t.Fatalf("%d opens", w.opens)
		}
	})
	f.mu.Lock()
	f.silent = false
	f.mu.Unlock()
	open()
	m.firmwareFound()
	if v := view(m); v.Status != "error" || !strings.Contains(v.Error, "занят") || w.dev("opkgtun0").w != nil {
		t.Fatalf("firc's interface: status %q, error %q", v.Status, v.Error)
	}
	if r := f.rec("OpkgTun1"); r["up"] != true || w.dev("opkgtun1").w == nil {
		t.Fatalf("not registered: %v", r)
	}
	w.set(func() {
		if w.opens != 4 {
			t.Fatalf("%d opens: a tunnel that has nothing to do with the firmware was restarted", w.opens)
		}
	})
	m.firmwareFound()
	w.set(func() {
		if w.opens != 4 {
			t.Fatal("registered twice")
		}
	})
}
