package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"awg-lite/internal/warp"
)

// runScan is a CLI diagnostic: register a throwaway WARP account and report
// which endpoint/profile combinations work from this network.
func runScan(profile string, per int) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Println("регистрация временного аккаунта WARP…")
	acc, err := warp.RegisterAuto(ctx, warp.APIOptions{Fragment: true, Proxy: os.Getenv("AWG_API_PROXY"), Iface: os.Getenv("AWG_API_IFACE")}, func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		return 1
	}
	fmt.Printf("аккаунт %s, адрес %s\n", acc.ID, acc.AddrV4)
	id := warp.Identity{PrivateKey: acc.PrivateKey, PeerKey: acc.PeerKey, AddrV4: acc.AddrV4}
	names := warp.ProfileNames()
	if profile != "" {
		names = []string{profile}
	}
	okAny := false
	for _, pn := range names {
		p, ok := warp.GetProfile(pn)
		if !ok {
			fmt.Fprintln(os.Stderr, "неизвестный профиль", pn)
			return 2
		}
		var cands []warp.Candidate
		for _, ep := range warp.RandomEndpoints(per, warp.PrimaryPorts) {
			cands = append(cands, warp.Candidate{Endpoint: ep, Profile: pn, Params: p.Params(), Keepalive: p.Keepalive})
		}
		start := time.Now()
		res := warp.Scan(ctx, id, cands, warp.ScanOptions{Concurrency: 6, Want: 5})
		good := 0
		for _, r := range res {
			if r.OK {
				good++
			}
		}
		fmt.Printf("\n== %s (%s): рабочих %d из %d проверенных, %.0f с\n", pn, p.Desc, good, len(res), time.Since(start).Seconds())
		for i, r := range res {
			if i >= 5 {
				break
			}
			status := "OK"
			if !r.OK {
				status = r.Err
			}
			fmt.Printf("  %-22s рукопож. %5.0f мс  RTT %5.0f мс  потери %3.0f%%  %s\n", r.Endpoint, r.Handshake, r.RTT, r.Loss*100, status)
		}
		if good > 0 {
			okAny = true
		}
		if ctx.Err() != nil {
			break
		}
	}
	if !okAny {
		return 1
	}
	return 0
}
