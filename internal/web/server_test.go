package web

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"awg-lite/internal/access"
	"awg-lite/internal/manager"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

func newHandler(t *testing.T) (*store.Store, func(method, path, body string) (int, string)) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(manager.New(context.Background(), st), access.New(":2223", ":2223", func() []string { return st.Settings().PanelNames }, nil))
	return st, func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "192.168.1.1:2223"
		r.Header.Set("X-Awg-Lite", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
}

func TestSettings(t *testing.T) {
	st, call := newHandler(t)
	put := func(k string, v any) (int, string) {
		b, _ := json.Marshal(st.Settings())
		m := map[string]any{}
		_ = json.Unmarshal(b, &m)
		m[k] = v
		b, _ = json.Marshal(m)
		return call("PUT", "/api/settings", string(b))
	}
	if c, _ := put("probe_target", "2606:4700:4700::1111"); c != http.StatusBadRequest || st.Settings().ProbeTarget != "1.1.1.1" {
		t.Fatalf("code %d, target %q", c, st.Settings().ProbeTarget)
	}
	if c, _ := put("probe_target", " ya.ru "); c != http.StatusOK || st.Settings().ProbeTarget != "ya.ru" {
		t.Fatalf("code %d, target %q", c, st.Settings().ProbeTarget)
	}
	if c, body := put("loss_max_pct", 0); c != http.StatusOK || st.Settings().LossMaxPct != 1 || !strings.Contains(body, "порог потерь") {
		t.Fatalf("code %d, loss %d, %s", c, st.Settings().LossMaxPct, body)
	}
	if c, body := put("loss_max_pct", nil); c != http.StatusOK || st.Settings().LossMaxPct != 30 || strings.Contains(body, "порог") {
		t.Fatalf("an empty field: code %d, loss %d, %s", c, st.Settings().LossMaxPct, body)
	}
	if c, body := put("interval_sec", 2.5); c != http.StatusBadRequest || !strings.Contains(body, "интервал проверки: нужно целое число") {
		t.Fatalf("a fraction: code %d, %s", c, body)
	}
	if c, body := call("PATCH", "/api/tunnels/x", `{"mtu":1280.5}`); c != http.StatusBadRequest || !strings.Contains(body, "mtu: нужно целое число") {
		t.Fatalf("a fraction: code %d, %s", c, body)
	}
	if c, body := put("listen", "192.0.2.1:2223"); c != http.StatusBadRequest || st.Settings().Listen != ":2223" || !strings.Contains(body, "не подходит") {
		t.Fatalf("an address of another machine: code %d, saved %s, %s", c, st.Settings().Listen, body)
	}
	if c, _ := put("panel_names", []string{" https://AWG.Example.org:8443/x ", "awg.example.org", ""}); c != http.StatusOK || !slices.Equal(st.Settings().PanelNames, []string{"awg.example.org"}) {
		t.Fatalf("code %d, names %v", c, st.Settings().PanelNames)
	}
}

// The panel relies on these fields being where they are, and gets no others: a
// new stored field must not reach the browser unnoticed.
func TestStateShape(t *testing.T) {
	st, call := newHandler(t)
	r, err := warp.NewRecipe("awg3.1", warp.MaskQUIC, map[string]string{"jc": "5"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := warp.GenKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutTunnel(&store.Tunnel{ID: "1", Name: "w", Iface: "awg0", Kind: "warp", Warp: &store.WarpInfo{
		Account: warp.Account{PrivateKey: key, PeerKey: warp.PeerPublicKey, AddrV4: "172.16.0.2", Token: "SECRETTOKEN"}, Recipe: r, Endpoint: "162.159.192.1:500"}}); err != nil {
		t.Fatal(err)
	}
	c, body := call("GET", "/api/state", "")
	if c != http.StatusOK || strings.Contains(body, "SECRET") || strings.Contains(body, key) {
		t.Fatalf("code %d, or a secret leaks", c)
	}
	var s struct {
		Tunnels        []map[string]any
		Settings       map[string]any
		Limits         map[string]store.Limit
		Masks          []struct{ Kind, Name, Desc string }
		DefaultProfile string `json:"default_profile"`
		Profiles       []map[string]any
	}
	if err := json.Unmarshal([]byte(body), &s); err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(s.Tunnels[0]))
	want := []string{"auto_heal", "baseline", "created", "dns_default", "effective", "enabled", "endpoint", "fails", "id", "iface", "kind", "mask", "mask_kind", "monitor", "mtu", "name", "status", "uptime", "version", "warp"}
	if !slices.Equal(keys, want) {
		t.Fatalf("tunnel fields\n%v, want\n%v", keys, want)
	}
	w := s.Tunnels[0]["warp"].(map[string]any)
	if got := slices.Sorted(maps.Keys(w)); !slices.Equal(got, []string{"imported", "mask_mode", "overrides", "profile"}) || w["profile"] != "awg3.1" || w["mask_mode"] != "quic" || w["imported"] != false {
		t.Fatalf("%v", w)
	}
	for key, l := range s.Limits {
		if _, ok := s.Settings[key]; !ok || l.Min > l.Default || l.Default > l.Max || l.Min > l.Zero || l.Zero > l.Max {
			t.Errorf("limit %s: %+v, setting exists: %v", key, l, ok)
		}
	}
	if len(s.Limits) != 15 || len(s.Masks) != len(warp.Masks()) || s.Masks[0].Name == "" || s.DefaultProfile != warp.DefaultProfile || len(s.Profiles) != 2 {
		t.Fatalf("%d limits, masks %v, default %q", len(s.Limits), s.Masks, s.DefaultProfile)
	}
}
