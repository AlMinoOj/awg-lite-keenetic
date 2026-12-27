package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// fakeRCI keeps a tiny running config and applies the commands awg-lite sends.
type fakeRCI struct {
	mu     sync.Mutex
	ifs    map[string]map[string]any
	ns     []NameServer
	posts  []string
	fail   string // refuse commands containing this text
	silent bool   // still booting
}

func (f *fakeRCI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.silent:
		w.WriteHeader(http.StatusServiceUnavailable)
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "show/version"):
		json.NewEncoder(w).Encode(map[string]any{"release": "5.0.6"})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "show/rc/interface"):
		json.NewEncoder(w).Encode(f.ifs)
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "show/rc/ip/name-server"):
		json.NewEncoder(w).Encode(f.ns)
	case r.Method == http.MethodPost:
		b, _ := io.ReadAll(r.Body)
		f.posts = append(f.posts, string(b))
		var cmds []map[string]any
		json.Unmarshal(b, &cmds)
		var ans []any
		for _, c := range cmds {
			raw, _ := json.Marshal(c)
			if f.fail != "" && strings.Contains(string(raw), f.fail) {
				ans = append(ans, map[string]any{"x": map[string]any{"status": []any{map[string]any{"status": "error", "message": "refused"}}}})
				continue
			}
			f.apply(c)
			ans = append(ans, map[string]any{"x": map[string]any{"status": []any{map[string]any{"status": "message", "message": "ok"}}}})
		}
		json.NewEncoder(w).Encode(ans)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeRCI) apply(c map[string]any) {
	if i, ok := c["interface"].(map[string]any); ok {
		name := i["name"].(string)
		if i["no"] == true {
			delete(f.ifs, name)
			return
		}
		rec := f.ifs[name]
		if rec == nil {
			rec = map[string]any{}
			f.ifs[name] = rec
		}
		for k, v := range i {
			if k == "ip" {
				ip, _ := rec["ip"].(map[string]any)
				if ip == nil {
					ip = map[string]any{}
				}
				for k2, v2 := range v.(map[string]any) {
					ip[k2] = v2
				}
				rec["ip"] = ip
			} else if k != "name" {
				rec[k] = v
			}
		}
	}
	if ip, ok := c["ip"].(map[string]any); ok {
		n := ip["name-server"].(map[string]any)
		if n["no"] == true {
			var keep []NameServer
			for _, x := range f.ns {
				if !(x.Address == n["address"] && x.Interface == n["interface"]) {
					keep = append(keep, x)
				}
			}
			f.ns = keep
		} else {
			f.ns = append(f.ns, NameServer{Address: n["address"].(string), Interface: n["interface"].(string)})
		}
	}
}

func newFake(t *testing.T) (*fakeRCI, *Client) {
	f := &fakeRCI{ifs: map[string]map[string]any{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Client{Base: srv.URL + "/rci/", HC: srv.Client()}
}

func TestEnsureCreatesAndConverges(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	if !c.Available(ctx) {
		t.Fatal("fake RCI not available")
	}
	w := Want{Name: "OpkgTun2", Desc: "AutoConfig", MTU: 1280, Up: true, DNS: []string{"1.1.1.1", "1.0.0.1"}}
	changed, err := c.Ensure(ctx, w)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	recs, _ := c.Records(ctx)
	r := recs["OpkgTun2"]
	if r.Description != "AutoConfig" || !r.Public || r.Address != "" || r.MTU != 1280 || !r.Up {
		t.Fatalf("%+v", r)
	}
	if len(f.ns) != 2 {
		t.Fatalf("ns %v", f.ns)
	}
	// second run: nothing to change, nothing to save
	n := len(f.posts)
	changed, err = c.Ensure(ctx, w)
	if err != nil || changed || len(f.posts) != n {
		t.Fatalf("not idempotent: changed=%v err=%v posts %d→%d", changed, err, n, len(f.posts))
	}
	// rename + other DNS
	w.Desc, w.DNS = "Germany", []string{"9.9.9.9"}
	if changed, err = c.Ensure(ctx, w); err != nil || !changed {
		t.Fatal(changed, err)
	}
	recs, _ = c.Records(ctx)
	if recs["OpkgTun2"].Description != "Germany" || len(f.ns) != 1 || f.ns[0].Address != "9.9.9.9" {
		t.Fatalf("%+v %v", recs["OpkgTun2"], f.ns)
	}
}

func TestEnsureRefusesFircRecord(t *testing.T) {
	f, c := newFake(t)
	f.ifs["OpkgTun0"] = map[string]any{"description": "firc:abc vless"}
	_, err := c.Ensure(context.Background(), Want{Name: "OpkgTun0", Desc: "x", Up: true})
	if err == nil || !strings.Contains(err.Error(), "firc") {
		t.Fatalf("err = %v", err)
	}
	if len(f.posts) != 0 {
		t.Fatal("must not touch firc's record")
	}
}

func TestPostError(t *testing.T) {
	f, c := newFake(t)
	f.fail = "security-level"
	_, err := c.Ensure(context.Background(), Want{Name: "OpkgTun1", Desc: "x", Up: true})
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
}

func TestEnsureSharedAddress(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	// a leftover address is dropped, the rest applied
	f.ifs["OpkgTun2"] = map[string]any{"description": "old", "ip": map[string]any{"address": map[string]any{"address": "172.16.0.2", "mask": "255.255.255.255"}}}
	w := Want{Name: "OpkgTun2", Desc: "AutoConfig", MTU: 1280, Up: true, DNS: []string{"1.1.1.1"}}
	changed, err := c.Ensure(ctx, w)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	recs, _ := c.Records(ctx)
	r := recs["OpkgTun2"]
	if r.Address != "" || !r.Up || r.Description != "AutoConfig" || r.MTU != 1280 || len(f.ns) != 1 {
		t.Fatalf("%+v %v", r, f.ns)
	}
	if changed, err = c.Ensure(ctx, w); err != nil || changed {
		t.Fatal("not idempotent", changed, err)
	}
	// a refusal does not stop the rest: up and DNS are still applied
	f.fail = "address"
	f.ifs["OpkgTun5"] = map[string]any{"description": "old", "ip": map[string]any{"address": map[string]any{"address": "10.9.0.2"}}}
	w.Name, w.DNS = "OpkgTun5", nil
	_, err = c.Ensure(ctx, w)
	recs, _ = c.Records(ctx)
	if err == nil || !recs["OpkgTun5"].Up || recs["OpkgTun5"].Description != "AutoConfig" {
		t.Fatalf("err=%v %+v", err, recs["OpkgTun5"])
	}
}

func TestRemoveClearsDNS(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	c.Ensure(ctx, Want{Name: "OpkgTun3", Desc: "x", Up: true, DNS: []string{"1.1.1.1"}})
	f.ns = append(f.ns, NameServer{Address: "8.8.8.8", Interface: "OpkgTun9"})
	if err := c.Remove(ctx, "OpkgTun3"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.ifs["OpkgTun3"]; ok || len(f.ns) != 1 || f.ns[0].Interface != "OpkgTun9" {
		t.Fatalf("%v %v", f.ifs, f.ns)
	}
}

func TestNames(t *testing.T) {
	for dev, want := range map[string]string{"opkgtun0": "OpkgTun0", "opkgtun16": "OpkgTun16", "opkgtun17": "", "opkgtun01": "", "awg0": "", "opkgtun": ""} {
		if got := RecOf(dev); got != want {
			t.Fatalf("%s: %q, want %q", dev, got, want)
		}
	}
}

func TestForeignRecordIsLeftAlone(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	f.ifs["OpkgTun0"] = map[string]any{"description": "firc:abc", "up": true}
	if _, err := c.Ensure(ctx, Want{Name: "OpkgTun0", Desc: "x", Up: true}); !errors.Is(err, ErrForeign) {
		t.Fatalf("Ensure: %v", err)
	}
	if err := c.SetUp(ctx, "OpkgTun0", false); err != nil {
		t.Fatal(err)
	}
	if err := c.SetUp(ctx, "OpkgTun7", false); err != nil {
		t.Fatal(err)
	}
	if len(f.posts) != 0 || f.ifs["OpkgTun0"]["up"] != true || f.ifs["OpkgTun7"] != nil {
		t.Fatalf("a foreign or missing record was changed: %v", f.posts)
	}
	f.ifs["OpkgTun1"] = map[string]any{"description": "mine", "up": true}
	if err := c.SetUp(ctx, "OpkgTun1", false); err != nil || f.ifs["OpkgTun1"]["up"] != false {
		t.Fatalf("own record: %v, %v", err, f.ifs["OpkgTun1"])
	}
}

func TestOwnNameLikeForeign(t *testing.T) {
	_, c := newFake(t)
	w := Want{Name: "OpkgTun3", Desc: "firc: main", Up: true}
	for range 2 {
		if _, err := c.Ensure(context.Background(), w); err != nil {
			t.Fatal(err)
		}
	}
	if recs, _ := c.Records(context.Background()); recs["OpkgTun3"].Description != "firc main" {
		t.Fatalf("%q", recs["OpkgTun3"].Description)
	}
}

func TestLongNameConverges(t *testing.T) {
	_, c := newFake(t)
	ctx := context.Background()
	w := Want{Name: "OpkgTun3", Desc: "x" + strings.Repeat("ж", 50), MTU: 1280, Up: true} // byte 64 is inside a letter
	if changed, err := c.Ensure(ctx, w); err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	recs, _ := c.Records(ctx)
	if d := recs["OpkgTun3"].Description; !utf8.ValidString(d) || strings.Contains(d, "\ufffd") || len(d) != 63 {
		t.Fatalf("description %q", d)
	}
	if changed, err := c.Ensure(ctx, w); err != nil || changed {
		t.Fatalf("the config is written again on every start: %v %v", changed, err)
	}
}
