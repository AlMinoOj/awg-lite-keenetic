package warp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Asked in turn until one answers. None of them belongs to Cloudflare or sits
// behind it: that would say little about a WARP tunnel's way to other networks.
var exitURLs = []string{"https://checkip.amazonaws.com", "https://ident.me", "https://ipinfo.io/ip"}

// ExitIP returns the address under which the interface reaches the internet.
func ExitIP(ctx context.Context, iface string) (string, error) {
	return exitIP(ctx, newClient(APIOptions{Iface: iface}, false), exitURLs)
}

func exitIP(ctx context.Context, c *http.Client, urls []string) (string, error) {
	for _, u := range urls {
		if ip, err := askExit(ctx, c, u); err == nil {
			return ip, nil
		}
	}
	return "", errors.New("не удалось узнать внешний IP: туннель не отвечает")
}

func askExit(ctx context.Context, c *http.Client, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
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
	if ip, err := netip.ParseAddr(strings.TrimSpace(string(b))); err == nil {
		return ip.String(), nil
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

// Public LibreSpeed servers (librespeed.org) of several providers, none of them
// behind Cloudflare.
var speedServers = []string{
	"https://ams.speedtest.clouvider.net/backend/",
	"https://fra.speedtest.clouvider.net/backend/",
	"https://lon.speedtest.clouvider.net/backend/",
	"https://nyc.speedtest.clouvider.net/backend/",
	"https://la.speedtest.clouvider.net/backend/",
	"https://amsspeed.sharktech.net/backend/",
	"https://chispeed.sharktech.net/backend/",
	"https://speedtest.cesnet.cz/backend/",
	"https://st-be-rm2.infra.garr.it/",
	"https://speed.fs-it.systems/backend/",
	"https://librespeed.turris.cz/backend/",
	"https://speedtest1.sox.rs/librespeed/backend/",
}

// Speed measures an interface in one direction and returns Mbit/s.
func Speed(ctx context.Context, iface string, up bool) (float64, error) {
	return speed(ctx, newClient(APIOptions{Iface: iface}, false), speedServers, up)
}

// nearest returns the server that is the first to deliver a little data, "" if
// none does. An answer alone says too little: some networks let the beginning
// of a foreign connection pass, about 16 KB, and then stop it.
func nearest(ctx context.Context, c *http.Client, servers []string) string {
	ctx, cancel := context.WithTimeout(ctx, pickTime)
	defer cancel()
	first := make(chan string, len(servers))
	for _, host := range servers {
		go func() {
			if deliver(ctx, c, host) != nil {
				host = ""
			}
			first <- host
		}()
	}
	for range servers {
		if host := <-first; host != "" {
			return host
		}
	}
	return ""
}

func deliver(ctx context.Context, c *http.Client, host string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, host+"garbage.php?ckSize=1", nil)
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

func speed(ctx context.Context, c *http.Client, servers []string, up bool) (float64, error) {
	host := nearest(ctx, c, servers)
	if host == "" {
		return 0, errors.New("не удалось измерить скорость: серверы не отвечают")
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
			for ctx.Err() == nil && transfer(ctx, c, host, up, m) == nil {
			}
		})
	}
	wg.Wait()
	if v := m.mbps(); v > 0 {
		return v, nil
	}
	return 0, errors.New("не удалось измерить скорость: туннель не отвечает")
}

func transfer(ctx context.Context, c *http.Client, host string, up bool, m *meter) error {
	method, url, body := http.MethodGet, host+"garbage.php?ckSize=25", io.Reader(nil) // MB
	if up {
		method, url, body = http.MethodPost, host+"empty.php", io.TeeReader(io.LimitReader(zeros{}, speedChunk), m)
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
