package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeTarget(t *testing.T) {
	for s, ok := range map[string]bool{
		"1.1.1.1": true, "ya.ru": true,
		"2606:4700:4700::1111": false, "::1": false, "1.1.1.1:53": false, "https://ya.ru": false, "ya ru": false,
	} {
		if (CheckProbeTarget(s) == nil) != ok {
			t.Errorf("%q: %v", s, CheckProbeTarget(s))
		}
	}
	// a value saved by an older version must not reach the ping code
	s := Defaults()
	s.ProbeTarget = "2606:4700:4700::1111"
	s.Normalize()
	if s.ProbeTarget != Defaults().ProbeTarget {
		t.Fatalf("probe target %q", s.ProbeTarget)
	}
}

func TestSaveAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a much longer first name", "b"} { // the second write is shorter
		if err := s.PutTunnel(&Tunnel{ID: "1", Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind: %v", err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Tunnel("1"); !ok || got.Name != "b" {
		t.Fatalf("%+v %v", got, ok)
	}
}

func TestSettingsCheck(t *testing.T) {
	for name, c := range map[string]struct {
		set func(*Settings)
		ok  bool
	}{
		"defaults":         {func(*Settings) {}, true},
		"empty listen":     {func(s *Settings) { s.Listen = "" }, true},
		"listen on one IP": {func(s *Settings) { s.Listen = "192.168.1.1:2223" }, true},
		"listen w/o port":  {func(s *Settings) { s.Listen = "2223" }, false},
		"listen, no port":  {func(s *Settings) { s.Listen = ":" }, false},
		"listen, bad port": {func(s *Settings) { s.Listen = ":99999" }, false},
		"proxy":            {func(s *Settings) { s.APIProxy = "socks5://127.0.0.1:1080" }, true},
		"proxy with DNS":   {func(s *Settings) { s.APIProxy = "socks5h://127.0.0.1:1080" }, true},
		"proxy w/o scheme": {func(s *Settings) { s.APIProxy = "127.0.0.1:1080" }, false},
		"fwmark":           {func(s *Settings) { s.Fwmark = 0xffffffff }, true},
		"negative fwmark":  {func(s *Settings) { s.Fwmark = -1 }, false},
		"IPv6 ping target": {func(s *Settings) { s.ProbeTarget = "::1" }, false},
	} {
		s := Defaults()
		c.set(&s)
		if err := s.Check(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNormalizeSaysWhatItFixed(t *testing.T) {
	s := Defaults()
	if fixed := s.Normalize(); fixed != nil {
		t.Fatalf("defaults were changed: %v", fixed)
	}
	s.LossMaxPct, s.ScanConcurrency, s.CooldownSec, s.HandshakeMaxSec, s.RTTFactor = 0, 99, 0, 0, 0
	s.RotateProfiles, s.Fwmark = nil, -1
	s.MaskDomains = []string{"https://ya.ru/", "просто текст"}
	fixed := strings.Join(s.Normalize(), "\n")
	if s.LossMaxPct != 1 || s.Fwmark != 0 || s.ScanConcurrency != 16 || s.CooldownSec != 0 || s.HandshakeMaxSec != 180 || s.RTTFactor != 3 || len(s.RotateProfiles) != 2 || len(s.MaskDomains) != 1 {
		t.Fatalf("%+v", s)
	}
	for _, want := range []string{"порог потерь: 0 заменено на 1", "сканера: 99 заменено на 16", "профили для ротации", "fwmark", "просто текст"} {
		if !strings.Contains(fixed, want) {
			t.Errorf("%q is not reported in:\n%s", want, fixed)
		}
	}
}

func TestFailedUpdateChangesNothing(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutTunnel(&Tunnel{ID: "1", Name: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *State) error { st.Tunnels[0].Name = "b"; return errors.New("no") }); err == nil {
		t.Fatal("no error")
	}
	// a disk that cannot be written: the temporary file's name is taken
	if err := os.Mkdir(filepath.Join(dir, "state.json.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTunnel(&Tunnel{ID: "1", Name: "c"}); err == nil {
		t.Fatal("no error")
	}
	if got, _ := s.Tunnel("1"); got.Name != "a" {
		t.Fatalf("name %q after failed updates", got.Name)
	}
}

// state.json as written by 0.1.5 must keep working, and stay readable for it.
func TestOldStateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := `{"settings":{"listen":":2223","interval_sec":10,"loss_max_pct":30,"mask_domains":["ya.ru"]},"tunnels":[{"id":"1","name":"w","iface":"opkgtun0","kind":"warp","enabled":true,"monitor":true,"auto_heal":true,"warp":{
		"account":{"private_key":"k","peer_key":"p","addr_v4":"172.16.0.2"},"profile":"awg3.1","params":{"jc":"4","i1":"x"},"overrides":{"jc":"5"},"keepalive":"20-30","endpoint":"162.159.192.1:500","good_endpoints":["162.159.192.1:500"],"mask_mode":"quic"}}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	tun, _ := s.Tunnel("1")
	w := tun.Warp
	if w.Profile != "awg3.1" || w.Params["i1"] != "x" || w.Overrides["jc"] != "5" || w.Keepalive != "20-30" || w.MaskMode != "quic" ||
		w.Account.PrivateKey != "k" || w.Endpoint != "162.159.192.1:500" || len(w.GoodEndpoints) != 1 || s.Settings().MaskDomains[0] != "ya.ru" {
		t.Fatalf("%+v", w)
	}
	if err := s.PutTunnel(tun); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(path)
	for _, key := range []string{`"profile": "awg3.1"`, `"params": {`, `"overrides": {`, `"mask_mode": "quic"`, `"endpoint": "162.159.192.1:500"`} {
		if !strings.Contains(string(saved), key) {
			t.Errorf("%s is missing from the saved file", key)
		}
	}
}
