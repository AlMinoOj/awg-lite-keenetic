package warp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExitIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4":
			_, _ = io.WriteString(w, "198.51.100.7\n")
		case "/plain":
			_, _ = io.WriteString(w, "2001:db8::7")
		case "/portal":
			_, _ = io.WriteString(w, "<html>please log in</html>")
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	for urls, want := range map[string]string{"/v4": "198.51.100.7", "/plain": "2001:db8::7", "/broken /portal /v4": "198.51.100.7", "/portal": ""} {
		var list []string
		for _, u := range strings.Fields(urls) {
			list = append(list, srv.URL+u)
		}
		if ip, err := exitIP(context.Background(), srv.Client(), list); ip != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", urls, ip, err)
		}
	}
}

// speedServer is a LibreSpeed backend that needs some time to answer.
func speedServer(t *testing.T, delay time.Duration, cut bool, used *atomic.Int64) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/empty.php" && r.Method == http.MethodPost:
			n, _ := io.Copy(io.Discard, r.Body)
			used.Add(n)
		case r.URL.Path == "/garbage.php":
			time.Sleep(delay)
			if cut { // as some providers do it
				_, _ = io.CopyN(w, zeros{}, 16<<10)
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
				return
			}
			mb, _ := strconv.Atoi(r.URL.Query().Get("ckSize"))
			n, _ := io.CopyN(w, zeros{}, int64(mb)<<20)
			used.Add(n)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func TestSpeed(t *testing.T) {
	var near, far, cut atomic.Int64
	broken := httptest.NewServer(http.NotFoundHandler())
	defer broken.Close()
	servers := []string{speedServer(t, time.Second, false, &far), broken.URL + "/", speedServer(t, 0, true, &cut), speedServer(t, 20*time.Millisecond, false, &near)}
	for _, up := range []bool{false, true} {
		began := time.Now()
		if v, err := speed(context.Background(), http.DefaultClient, servers, up); err != nil || v < 10 || time.Since(began) > speedTime+pickTime {
			t.Errorf("up %v: %.0f Mbit/s, %v, after %v", up, v, err, time.Since(began))
		}
		if near.Swap(0) == 0 || far.Load() != 0 {
			t.Errorf("up %v: not the nearest server that delivers", up)
		}
	}
	if _, err := speed(context.Background(), http.DefaultClient, []string{broken.URL + "/"}, false); err == nil {
		t.Error("nobody answered, and there is a speed")
	}
}

func TestMeterLeavesOutTheStart(t *testing.T) {
	m := &meter{began: time.Now().Add(-500 * time.Millisecond), limit: 1 << 40, full: func() {}}
	_, _ = m.Write(make([]byte, 1000)) // slow
	m.began = time.Now().Add(-5 * time.Second)
	_, _ = m.Write(make([]byte, 1_000_000))
	if v := m.mbps(); v < 1.9 || v > 2.1 { // 8 Mbit in 4 s
		t.Fatalf("%.2f Mbit/s", v)
	}
}
