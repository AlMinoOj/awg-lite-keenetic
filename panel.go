package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// panel keeps the web panel reachable. The tunnels never depend on it: with a
// wrong or not yet available address awg-lite goes on without the panel and
// keeps trying, and after a while opens it on the fallback address, so that a
// mistake in the settings can be corrected without SSH.
type panel struct {
	addr, fallback string
	retry          time.Duration // between attempts
	patience       time.Duration // before the fallback; a LAN address may come up late
	note           func(level, msg string)
	opened         func(addr string) // told where the panel really is
}

// serve runs until ctx ends or srv is shut down.
func (p panel) serve(ctx context.Context, srv *http.Server) {
	for {
		l := p.listen(ctx)
		if l == nil {
			return
		}
		p.opened(l.Addr().String())
		err := srv.Serve(l)
		if errors.Is(err, http.ErrServerClosed) {
			return
		}
		p.note("error", fmt.Sprintf("веб-интерфейс остановился: %v; открываю снова", err))
	}
}

// listen returns a listener, or nil once ctx ends.
func (p panel) listen(ctx context.Context) net.Listener {
	began, told := time.Now(), false
	for {
		l, err := net.Listen("tcp", p.addr)
		if err == nil {
			p.note("info", "веб-интерфейс на "+p.addr)
			return l
		}
		if !told {
			told = true
			p.note("error", fmt.Sprintf("веб-интерфейс не открылся: %v; туннели работают, пробую снова", err))
		}
		if p.fallback != p.addr && time.Since(began) >= p.patience {
			if l, e := net.Listen("tcp", p.fallback); e == nil {
				p.note("warn", fmt.Sprintf("адрес веб-интерфейса %s недоступен, панель открыта на %s; исправьте адрес в настройках", p.addr, p.fallback))
				return l
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(p.retry):
		}
	}
}
