package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"awg-lite/internal/engine"
	"awg-lite/internal/memtun"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// probeSustain checks, per profile, whether a WARP session keeps passing
// traffic for a while (DPI often lets the first seconds through, then cuts).
func probeSustain(t *store.Tunnel, fwmark int, profiles []string, secs int) int {
	w := t.Warp
	id := warp.Identity{PrivateKey: w.Account.PrivateKey, PeerKey: w.Account.PeerKey, AddrV4: w.Account.AddrV4}
	src := netip.MustParsePrefix(withSlash(w.Account.AddrV4)).Addr()
	dst := netip.MustParseAddr("1.1.1.1")
	if len(profiles) == 0 {
		profiles = warp.ProfileNames()
	}
	if v := os.Getenv("AWG_MASK_DOMAINS"); v != "" { // probe only: restrict the QUIC mask pool
		warp.SetMaskDomains(strings.Split(v, ","))
	}
	if v, err := strconv.Atoi(os.Getenv("AWG_SUSTAIN_SECS")); err == nil && v > 0 {
		secs = v
	}
	ctx := context.Background()
	for _, pn := range profiles {
		p, ok := warp.GetProfile(pn)
		if !ok {
			fmt.Println("неизвестный профиль", pn)
			continue
		}
		var dev *engine.Device
		var mt *memtun.Tun
		var ep, mask string
		tries := 0
		for _, e := range warp.RandomEndpoints(1, warp.PrimaryPorts) {
			if tries >= 40 {
				break
			}
			tries++
			params := warp.ApplyMaskMode(p.Params(), os.Getenv("AWG_MASK_MODE")) // probe only
			cfg := warp.BuildConfig(id, e, params, p.Keepalive, 1280)
			cfg.DropServerSide()
			m := memtun.New(1280)
			d, err := engine.Open(ctx, "sustain", m, cfg, fwmark, map[int]string{0: e}, true)
			if err != nil {
				continue
			}
			if _, err := d.WaitHandshake(ctx, 2500*time.Millisecond); err != nil {
				d.Close()
				continue
			}
			if r := m.Ping(ctx, src, dst, 2, 200*time.Millisecond, 1500*time.Millisecond); r.Recv == 0 {
				d.Close()
				continue
			}
			dev, mt, ep, mask = d, m, e, warp.MaskLabel(params["i1"])
			break
		}
		if dev == nil {
			fmt.Printf("%-12s: не найдено рабочего эндпоинта за %d попыток\n", pn, tries)
			continue
		}
		var line strings.Builder
		ok1, firstFail := 0, -1
		for i := 0; i < secs; i++ {
			r := mt.Ping(ctx, src, dst, 1, 0, 900*time.Millisecond)
			if r.Recv > 0 {
				line.WriteByte('+')
				ok1++
			} else {
				line.WriteByte('.')
				if firstFail < 0 {
					firstFail = i
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		dev.Close()
		fmt.Printf("%-12s %-21s %-18s %s  %d/%d", pn, ep, mask, line.String(), ok1, secs)
		if firstFail >= 0 {
			fmt.Printf("  (первая потеря на ~%d с)", firstFail)
		}
		fmt.Println()
	}
	return 0
}
