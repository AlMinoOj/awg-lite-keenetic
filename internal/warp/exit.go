package warp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The services come in circles: the next one is asked when nobody in the one
// before has answered. Cloudflare is the last resort, because it says little
// about a WARP tunnel's way to other networks. But some servers let only a part
// of the internet through, and it is the part that nearly always works.
var exitURLs = [][]string{
	{"https://checkip.amazonaws.com", "https://ident.me", "https://ipinfo.io/ip"},
	{"https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace", "https://api.ipify.org"},
}

const exitTime = 4 * time.Second // for one circle

// ExitIP returns the address under which the interface reaches the internet.
func ExitIP(ctx context.Context, iface string) (string, error) {
	return exitIP(ctx, newClient(APIOptions{Iface: iface}, false), exitURLs)
}

func exitIP(ctx context.Context, c *http.Client, circles [][]string) (string, error) {
	var way reached
	for _, urls := range circles {
		ip, ok := race(way.trace(ctx), exitTime, urls, func(ctx context.Context, url string) (string, error) {
			return askExit(ctx, c, url)
		})
		if ok {
			return ip, nil
		}
	}
	return "", fmt.Errorf("не удалось узнать внешний IP: %s", way.problem())
}

// race runs ask for all items at once and returns the first success. The rest
// is cancelled.
func race[T, R any](ctx context.Context, timeout time.Duration, items []T, ask func(context.Context, T) (R, error)) (first R, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type answer struct {
		r   R
		err error
	}
	answers := make(chan answer, len(items))
	for _, it := range items {
		go func() {
			r, err := ask(ctx, it)
			answers <- answer{r, err}
		}()
	}
	for range items {
		if a := <-answers; a.err == nil {
			return a.r, true
		}
	}
	return first, false
}

// reached remembers how far the requests got, to tell the user what is wrong.
type reached struct{ connected atomic.Bool }

func (w *reached) trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{ConnectDone: func(_, _ string, err error) {
		if err == nil {
			w.connected.Store(true)
		}
	}})
}

func (w *reached) problem() string {
	if w.connected.Load() {
		return "соединение через туннель есть, но сервисы проверки не присылают ответ"
	}
	return "через туннель не открывается соединение ни с одним сервисом проверки"
}

func askExit(ctx context.Context, c *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	r, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(b)) { // the address alone, or "ip=1.2.3.4" among others
		if ip, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSpace(line), "ip=")); err == nil {
			return ip.String(), nil
		}
	}
	return "", errors.New("нет адреса в ответе")
}

const (
	speedTime    = 9 * time.Second
	speedWarm    = time.Second // the connections are still getting up to speed
	speedStreams = 4
	speedChunk   = 20_000_000  // what LibreSpeed's own page sends at once
	maxDown      = 100_000_000 // bytes of traffic a test may cost
	maxUp        = 50_000_000
	pickTime     = 6 * time.Second
	pickSize     = 256 << 10
)

// speedServer sends 25 MB or so from down and takes any data at up.
type speedServer struct{ down, up string }

func libreSpeed(backend string) speedServer {
	return speedServer{down: backend + "garbage.php?ckSize=25", up: backend + "empty.php"}
}

// Circles again: public LibreSpeed servers (librespeed.org) of several
// providers, none of them behind Cloudflare, and then Cloudflare's own.
var speedServers = [][]speedServer{
	{
		libreSpeed("https://ams.speedtest.clouvider.net/backend/"),
		libreSpeed("https://fra.speedtest.clouvider.net/backend/"),
		libreSpeed("https://lon.speedtest.clouvider.net/backend/"),
		libreSpeed("https://nyc.speedtest.clouvider.net/backend/"),
		libreSpeed("https://la.speedtest.clouvider.net/backend/"),
		libreSpeed("https://amsspeed.sharktech.net/backend/"),
		libreSpeed("https://chispeed.sharktech.net/backend/"),
		libreSpeed("https://speedtest.cesnet.cz/backend/"),
		libreSpeed("https://st-be-rm2.infra.garr.it/"),
		libreSpeed("https://speed.fs-it.systems/backend/"),
		libreSpeed("https://librespeed.turris.cz/backend/"),
		libreSpeed("https://speedtest1.sox.rs/librespeed/backend/"),
	},
	{{down: "https://speed.cloudflare.com/__down?bytes=25000000", up: "https://speed.cloudflare.com/__up"}},
}

// Speed measures an interface in one direction and returns Mbit/s.
func Speed(ctx context.Context, iface string, up bool) (float64, error) {
	return speed(ctx, newClient(APIOptions{Iface: iface}, false), speedServers, up)
}

// nearest returns the server that is the first to deliver a little data. An
// answer alone says too little: some networks let the beginning of a foreign
// connection pass, about 16 KB, and then stop it.
func nearest(ctx context.Context, c *http.Client, circles [][]speedServer) (speedServer, bool) {
	for _, servers := range circles {
		s, ok := race(ctx, pickTime, servers, func(ctx context.Context, s speedServer) (speedServer, error) {
			return s, deliver(ctx, c, s.down)
		})
		if ok {
			return s, true
		}
	}
	return speedServer{}, false
}

func deliver(ctx context.Context, c *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	r, err := c.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	_, err = io.CopyN(io.Discard, r.Body, pickSize)
	return err
}

func speed(ctx context.Context, c *http.Client, circles [][]speedServer, up bool) (float64, error) {
	var way reached
	server, ok := nearest(way.trace(ctx), c, circles)
	if !ok {
		return 0, fmt.Errorf("не удалось измерить скорость: %s", way.problem())
	}
	ctx, cancel := context.WithTimeout(ctx, speedTime)
	defer cancel()
	limit := int64(maxDown)
	if up {
		limit = maxUp
	}
	m := &meter{began: time.Now(), limit: limit, full: cancel}
	var wg sync.WaitGroup
	for range speedStreams {
		wg.Go(func() {
			for ctx.Err() == nil && transfer(ctx, c, server, up, m) == nil {
			}
		})
	}
	wg.Wait()
	if v := m.mbps(); v > 0 {
		return v, nil
	}
	return 0, errors.New("не удалось измерить скорость: передача данных оборвалась")
}

func transfer(ctx context.Context, c *http.Client, server speedServer, up bool, m *meter) error {
	method, url, body := http.MethodGet, server.down, io.Reader(nil)
	if up {
		method, url, body = http.MethodPost, server.up, io.TeeReader(io.LimitReader(zeros{}, speedChunk), m)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	if up {
		req.ContentLength = speedChunk
	}
	r, err := c.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return errors.New(r.Status)
	}
	if !up {
		_, err = io.Copy(m, r.Body)
	}
	return err
}

// meter counts bytes and leaves out the slow beginning.
type meter struct {
	began  time.Time
	limit  int64
	full   func()
	n      atomic.Int64
	warm   atomic.Int64 // bytes of the beginning
	latest atomic.Int64 // when the last bytes came, ns after began
}

func (m *meter) Write(b []byte) (int, error) {
	at := time.Since(m.began)
	if at < speedWarm {
		m.warm.Add(int64(len(b)))
	}
	m.latest.Store(int64(at))
	if m.n.Add(int64(len(b))) >= m.limit {
		m.full()
	}
	return len(b), nil
}

func (m *meter) mbps() float64 {
	n, at := m.n.Load(), time.Duration(m.latest.Load())
	if at > 2*speedWarm {
		n, at = n-m.warm.Load(), at-speedWarm
	}
	if at <= 0 {
		return 0
	}
	return float64(n) * 8 / 1e6 / at.Seconds()
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }
