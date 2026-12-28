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
		case "/v6":
			_, _ = io.WriteString(w, "2001:db8::7")
		case "/trace":
			_, _ = io.WriteString(w, "fl=1\nh=1.1.1.1\nip=198.51.100.8\nts=1\nwarp=on\n")
		case "/portal":
			_, _ = io.WriteString(w, "<html>please log in</html>")
		case "/silent": // takes the connection and never answers
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	for urls, want := range map[string]string{
		"/v4":                      "198.51.100.7",
		"/v6":                      "2001:db8::7",
		"/silent /broken /v4":      "198.51.100.7",
		"/v4 | /trace":             "198.51.100.7", // the second circle is not needed
		"/broken /portal | /trace": "198.51.100.8",
		"/portal":                  "",
	} {
		var circles [][]string
		for _, circle := range strings.Split(urls, "|") {
			var list []string
			for _, u := range strings.Fields(circle) {
				list = append(list, srv.URL+u)
			}
			circles = append(circles, list)
		}
		if ip, err := exitIP(context.Background(), srv.Client(), circles); ip != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", urls, ip, err)
		}
	}
}

func TestExitIPSaysWhatIsWrong(t *testing.T) {
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer silent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := exitIP(ctx, &http.Client{}, [][]string{{silent.URL}}); err == nil || !strings.Contains(err.Error(), "не присылают ответ") {
		t.Errorf("a silent service: %v", err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	if _, err := exitIP(context.Background(), &http.Client{}, [][]string{{closed.URL}}); err == nil || !strings.Contains(err.Error(), "не открывается соединение") {
		t.Errorf("nobody there: %v", err)
	}
}

// speedBackend is a LibreSpeed backend that needs some time to answer.
func speedBackend(t *testing.T, delay time.Duration, cut bool, used *atomic.Int64) speedServer {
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
	return libreSpeed(srv.URL + "/")
}

func TestSpeed(t *testing.T) {
	var near, far, cut atomic.Int64
	broken := httptest.NewServer(http.NotFoundHandler())
	defer broken.Close()
	nobody := libreSpeed(broken.URL + "/")
	circles := [][]speedServer{
		{speedBackend(t, time.Second, false, &far), nobody, speedBackend(t, 0, true, &cut), speedBackend(t, 20*time.Millisecond, false, &near)},
		{speedBackend(t, 0, false, &far)}, // not needed
	}
	for _, up := range []bool{false, true} {
		began := time.Now()
		if v, err := speed(context.Background(), http.DefaultClient, circles, up); err != nil || v < 10 || time.Since(began) > speedTime+pickTime {
			t.Errorf("up %v: %.0f Mbit/s, %v, after %v", up, v, err, time.Since(began))
		}
		if near.Swap(0) == 0 || far.Load() != 0 {
			t.Errorf("up %v: not the nearest server that delivers", up)
		}
	}
	if v, err := speed(context.Background(), http.DefaultClient, [][]speedServer{{nobody}, circles[1]}, false); err != nil || v < 10 || far.Load() == 0 {
		t.Errorf("the second circle: %.0f Mbit/s, %v", v, err)
	}
	if _, err := speed(context.Background(), http.DefaultClient, [][]speedServer{{nobody}}, false); err == nil {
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
