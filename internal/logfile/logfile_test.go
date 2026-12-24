package logfile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func size(t *testing.T, p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return -1
	}
	return st.Size()
}

func TestRotationKeepsLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	w, err := Open(p, 4096, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	line := bytes.Repeat([]byte("x"), 99)
	line = append(line, '\n')
	for i := 0; i < 1000; i++ { // 100 KB written into a 3 × 4 KB budget
		if _, err := w.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{p, p + ".1", p + ".2"} {
		if s := size(t, f); s <= 0 || s > 4096 {
			t.Fatalf("%s: size %d", f, s)
		}
	}
	if size(t, p+".3") != -1 {
		t.Fatal("only 3 files must be kept")
	}
	if u := w.Usage(); u > 3*4096 {
		t.Fatalf("usage %d", u)
	}
}

func TestShrinkLimits(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	w, _ := Open(p, 8192, 4)
	defer w.Close()
	for i := 0; i < 400; i++ {
		w.Write(bytes.Repeat([]byte("y"), 100))
	}
	w.SetLimits(4096, 1)
	if size(t, p+".1") != -1 || size(t, p+".2") != -1 || size(t, p+".3") != -1 {
		t.Fatal("archives must be removed when the count shrinks")
	}
	if s := size(t, p); s > 4096 {
		t.Fatalf("oversized current file must rotate: %d", s)
	}
	w.Write([]byte("after\n"))
	if s := size(t, p); s <= 0 {
		t.Fatal("writes must continue after rotation")
	}
}

func TestReopenAppends(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	w, _ := Open(p, 4096, 2)
	w.Write([]byte("one\n"))
	w.Close()
	w, _ = Open(p, 4096, 2)
	w.Write([]byte("two\n"))
	w.Close()
	b, _ := os.ReadFile(p)
	if string(b) != "one\ntwo\n" {
		t.Fatalf("%q", b)
	}
}

func TestHugeRecordIsCut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	w, _ := Open(p, 4096, 1)
	defer w.Close()
	n, err := w.Write(bytes.Repeat([]byte("z"), 10000))
	if err != nil || n != 10000 {
		t.Fatal(n, err)
	}
	if s := size(t, p); s != 4096 {
		t.Fatalf("size %d", s)
	}
}
