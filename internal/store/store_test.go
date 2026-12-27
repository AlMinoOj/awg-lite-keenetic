package store

import (
	"os"
	"path/filepath"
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
