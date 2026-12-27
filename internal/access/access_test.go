package access

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

func run(t *testing.T, a *Access) *notes {
	t.Helper()
	n := &notes{}
	a.note = n.add
	ctx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{Handler: ok}
	done := make(chan struct{})
	go func() { a.Serve(ctx, srv); close(done) }()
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

func TestFallsBackAndReturns(t *testing.T) {
	own, spare := freeAddr(t), freeAddr(t)
	busy, err := net.Listen("tcp", own)
	if err != nil {
		t.Fatal(err)
	}
	n := run(t, &Access{addr: own, fallback: spare, retry: 5 * time.Millisecond, patience: 20 * time.Millisecond})
	if !answers(spare) {
		t.Fatalf("no panel on the fallback address:\n%s", n)
	}
	if !strings.Contains(n.String(), own+" недоступен") || strings.Count(n.String(), "не открылся") != 1 {
		t.Fatalf("notes:\n%s", n)
	}
	busy.Close()
	if !answers(own) {
		t.Fatalf("the panel stayed away:\n%s", n)
	}
	if c, err := net.DialTimeout("tcp", spare, time.Second); err == nil {
		c.Close()
		t.Fatal("the fallback address is still open")
	}
}

func TestFallbackForAnUnknownAddress(t *testing.T) {
	spare := freeAddr(t)
	// an address that does not belong to this machine (TEST-NET-1)
	n := run(t, &Access{addr: "192.0.2.1:2223", fallback: spare, retry: 5 * time.Millisecond, patience: 20 * time.Millisecond})
	if !answers(spare) {
		t.Fatalf("no panel:\n%s", n)
	}
	time.Sleep(60 * time.Millisecond) // it keeps looking, and stays where it is
	if !answers(spare) || strings.Count(n.String(), "недоступен") != 1 {
		t.Fatalf("notes:\n%s", n)
	}
}

func TestWaitsForItsAddress(t *testing.T) {
	addr := freeAddr(t)
	busy, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	n := run(t, &Access{addr: addr, fallback: addr, retry: 5 * time.Millisecond})
	time.Sleep(30 * time.Millisecond)
	busy.Close()
	if !answers(addr) {
		t.Fatalf("the panel did not take the address once it was free:\n%s", n)
	}
}

func TestCheck(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	own, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	a := &Access{open: own.Addr().String()}
	for _, bad := range []string{busy.Addr().String(), "192.0.2.1:2223", "192.0.2.1:2299", "nonsense"} {
		if a.Check(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, good := range []string{own.Addr().String(), freeAddr(t)} { // its own port is not "busy"
		if err := a.Check(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

func TestGuard(t *testing.T) {
	a := New("", "", func() []string { return []string{"awg.example.org"} }, nil)
	h := a.Guard(ok)
	call := func(host, path, header string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		if header != "" {
			r.Header.Set("X-Awg-Lite", header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, host := range []string{"192.168.1.1:2223", "10.0.0.1", "[fe80::1]:2223", "localhost:2223", "keenetic", "Router.LAN:2223", "my.keenetic.net:2223", "awg.example.org", "AWG.example.org.:443"} {
		if c := call(host, "/api/state", "1"); c != http.StatusOK {
			t.Errorf("%s: %d", host, c)
		}
	}
	for _, host := range []string{"evil.example:2223", "example.org", "x.awg.example.org", "192.168.1.1.evil.example", "evil.lan.example", "my.keenetic.net.evil.example"} {
		if c := call(host, "/api/state", "1"); c != http.StatusMisdirectedRequest {
			t.Errorf("%s: %d", host, c)
		}
	}
	if c := call("192.168.1.1", "/api/state", ""); c != http.StatusForbidden {
		t.Errorf("without the header: %d", c)
	}
	// the page itself holds no secrets and has to show the reason
	if a, b := call("evil.example", "/", ""), call("evil.example", "/api/health", ""); a != 200 || b != 200 {
		t.Errorf("%d %d", a, b)
	}
}
