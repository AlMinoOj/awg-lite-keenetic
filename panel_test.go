package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type notes struct {
	mu   sync.Mutex
	text string
}

func (n *notes) add(_, msg string) { n.mu.Lock(); defer n.mu.Unlock(); n.text += msg + "\n" }
func (n *notes) String() string    { n.mu.Lock(); defer n.mu.Unlock(); return n.text }

var ok = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })

func answers(addr string) bool {
	c := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if r, err := c.Get("http://" + addr + "/"); err == nil {
			r.Body.Close()
			return true
		}
	}
	return false
}

func run(t *testing.T, p panel) *notes {
	t.Helper()
	n := &notes{}
	p.note, p.opened = n.add, func(addr string) { n.add("", "opened "+addr) }
	ctx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{Handler: ok}
	done := make(chan struct{})
	go func() { p.serve(ctx, srv); close(done) }()
	t.Cleanup(func() {
		cancel()
		srv.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("the panel did not stop")
		}
	})
	return n
}

func TestPanelFallsBack(t *testing.T) {
	good := freeAddr(t)
	// an address that does not belong to this machine (TEST-NET-1)
	n := run(t, panel{addr: "192.0.2.1:2223", fallback: good, retry: 5 * time.Millisecond, patience: 20 * time.Millisecond})
	if !answers(good) {
		t.Fatalf("no panel on the fallback address:\n%s", n)
	}
	if !strings.Contains(n.String(), "192.0.2.1:2223 недоступен") || !strings.Contains(n.String(), "opened "+good) || strings.Count(n.String(), "не открылся") != 1 {
		t.Fatalf("notes:\n%s", n)
	}
}

func TestPanelWaitsForItsAddress(t *testing.T) {
	addr := freeAddr(t)
	busy, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	n := run(t, panel{addr: addr, fallback: addr, retry: 5 * time.Millisecond})
	time.Sleep(30 * time.Millisecond)
	busy.Close()
	if !answers(addr) {
		t.Fatalf("the panel did not take the address once it was free:\n%s", n)
	}
}
