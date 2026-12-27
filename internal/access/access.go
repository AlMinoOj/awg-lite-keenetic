// Package access decides where the panel is open and whom it lets in.
//
// The panel has no password: it relies on being reachable from the home
// network only. Everything that keeps this true is here.
package access

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Access keeps the panel reachable. The tunnels never depend on it: with a
// wrong or not yet available address awg-lite goes on without the panel and
// keeps trying. After a while it opens the panel on the fallback address, so
// that a mistake in the settings can be corrected without SSH, and returns to
// the right one as soon as that is there.
type Access struct {
	addr, fallback string
	names          func() []string // the user's own names for the router
	note           func(level, msg string)
	retry          time.Duration // between attempts
	patience       time.Duration // before the fallback; a LAN address may come up late

	mu   sync.Mutex
	open string // where the panel is now
}

// New returns the access to a panel that should be open on addr. names lists
// the names from the settings; it is asked on every request.
func New(addr, fallback string, names func() []string, note func(level, msg string)) *Access {
	return &Access{addr: addr, fallback: fallback, names: names, note: note, retry: 5 * time.Second, patience: time.Minute}
}

// Serve runs until ctx ends or srv is shut down.
func (a *Access) Serve(ctx context.Context, srv *http.Server) {
	patience, away := a.patience, a.retry
	for {
		l, astray := a.listen(ctx, patience)
		if l == nil {
			return
		}
		a.mu.Lock()
		a.open = l.Addr().String()
		a.mu.Unlock()

		serving, stop := context.WithCancel(ctx)
		back := make(chan bool, 1)
		if astray {
			patience = 0 // if the right address fails after all, come back here at once
			away *= 2    // and ask less often: it may only look right
			go func() { back <- a.waitForOwn(serving, l, away) }()
		} else {
			back <- false
		}
		err := srv.Serve(l)
		stop()
		returning := <-back
		if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
			l.Close()
			return
		}
		if !returning {
			a.note("error", fmt.Sprintf("веб-интерфейс остановился: %v; открываю снова", err))
		}
	}
}

// listen returns a listener, or nil once ctx ends. astray tells that it is on
// the fallback address.
func (a *Access) listen(ctx context.Context, patience time.Duration) (l net.Listener, astray bool) {
	began, told := time.Now(), false
	for {
		l, err := net.Listen("tcp", a.addr)
		if err == nil {
			a.note("info", "веб-интерфейс на "+a.addr)
			return l, false
		}
		if !told {
			told = true
			a.note("error", fmt.Sprintf("веб-интерфейс не открылся: %v; туннели работают, пробую снова", err))
		}
		if a.fallback != a.addr && time.Since(began) >= patience {
			if l, e := net.Listen("tcp", a.fallback); e == nil {
				a.note("warn", fmt.Sprintf("адрес веб-интерфейса %s недоступен, панель пока открыта на %s", a.addr, a.fallback))
				return l, true
			}
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(a.retry):
		}
	}
}

// waitForOwn closes l, which ends its Serve, when the right address has become
// available. It returns false if ctx ends first.
func (a *Access) waitForOwn(ctx context.Context, l net.Listener, pause time.Duration) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(pause):
		}
		if a.Check(a.addr) == nil {
			l.Close()
			return true
		}
	}
}

// Check tells whether the panel could open on addr.
func (a *Access) Check(addr string) error {
	a.mu.Lock()
	now := a.open
	a.mu.Unlock()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	try := addr
	// the panel's own port is taken by the panel itself, so try the host alone
	if _, p, _ := net.SplitHostPort(now); p == port {
		try = net.JoinHostPort(host, "0")
	}
	l, err := net.Listen("tcp", try)
	if err != nil {
		return fmt.Errorf("адрес веб-интерфейса %s не подходит: %w", addr, err)
	}
	return l.Close()
}

// Guard keeps other web sites out. A page the user has open elsewhere can make
// the browser send requests here in two ways:
//   - from its own address. Then it cannot add the X-Awg-Lite header, because
//     the browser would ask us for permission first and get no answer;
//   - by pointing its own name at the router's address, so that the browser
//     takes the panel for a part of that site. Then the request carries that
//     name, and only names nobody else can own are let in.
func (a *Access) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/health" {
			if r.Header.Get("X-Awg-Lite") != "1" {
				http.Error(w, "missing X-Awg-Lite header", http.StatusForbidden)
				return
			}
			if name := HostName(r.Host); !a.knows(name) {
				http.Error(w, fmt.Sprintf("панель открыта по незнакомому имени %s. Откройте её по IP-адресу роутера и, если имя ваше, добавьте его в настройках: «Имена панели»", name), http.StatusMisdirectedRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// homeSuffixes cannot be registered on the internet.
var homeSuffixes = []string{".local", ".lan", ".home", ".home.arpa", ".internal", ".localhost"}

func (a *Access) knows(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil {
		return true
	}
	if !strings.Contains(name, ".") || name == "my.keenetic.net" {
		return true
	}
	return slices.ContainsFunc(homeSuffixes, func(s string) bool { return strings.HasSuffix(name, s) }) ||
		slices.Contains(a.names(), name)
}

// HostName strips the port from a Host header and brings the name to one form.
func HostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}
