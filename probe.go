package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"awg-lite/internal/engine"
	"awg-lite/internal/manager"
	"awg-lite/internal/memtun"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

// runProbe brings up short-lived copies of a saved tunnel with every
// TUN/bind combination and reports which ones complete a handshake.
func runProbe(dir, name, epOverride string, rescan bool, sustain string) int {
	st, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "состояние:", err)
		return 1
	}
	var t *store.Tunnel
	for _, x := range st.Tunnels() {
		if x.Name == name || x.Iface == name || x.ID == name {
			t = x
		}
	}
	if t == nil {
		fmt.Fprintln(os.Stderr, "туннель не найден:", name)
		return 1
	}
	cfg, err := manager.EffectiveConfig(t)
	if err != nil {
		fmt.Fprintln(os.Stderr, "конфиг:", err)
		return 1
	}
	var addrs []netip.Prefix
	for _, a := range cfg.Interface.Address {
		if p, err := netip.ParsePrefix(withSlash(a)); err == nil && p.Addr().Is4() {
			addrs = append(addrs, p)
		}
	}
	if epOverride != "" && len(cfg.Peers) > 0 {
		cfg.Peers[0].Endpoint = epOverride
	}
	fwmark := st.Settings().Fwmark
	if sustain != "" && t.Warp != nil {
		var pl []string
		if sustain != "all" {
			pl = strings.Split(sustain, ",")
		}
		return probeSustain(t, fwmark, pl, 30)
	}
	if rescan && t.Warp != nil {
		return probeRescan(t, fwmark)
	}
	ep := ""
	if len(cfg.Peers) > 0 {
		ep = cfg.Peers[0].Endpoint
	}
	fmt.Printf("туннель %s, эндпоинт %s, AWG %s, fwmark %d\n", t.Name, ep, cfg.Version(), fwmark)
	type combo struct {
		tun, bind string
	}
	combos := []combo{{"mem", "lite"}, {"mem", "std"}, {"kernel", "lite"}, {"kernel", "std"}}
	fail := 0
	for _, c := range combos {
		var td tun.Device
		if c.tun == "mem" {
			td = memtun.New(1280)
		} else {
			td, err = engine.CreateKernelTun("awgprobe0", 1280, addrs)
			if err != nil {
				fmt.Printf("  %-6s + %-4s : TUN: %v\n", c.tun, c.bind, err)
				fail++
				continue
			}
		}
		var b conn.Bind = engine.NewLiteBind()
		if c.bind == "std" {
			b = conn.NewDefaultBind()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		dev, err := engine.OpenBind(ctx, "probe-"+c.tun+"-"+c.bind, td, b, cfg, fwmark, nil, !engine.Verbose)
		if err != nil {
			fmt.Printf("  %-6s + %-4s : %v\n", c.tun, c.bind, err)
			cancel()
			fail++
			continue
		}
		hs, err := dev.WaitHandshake(ctx, 12*time.Second)
		ps, _ := dev.Stats()
		var rx, tx uint64
		for _, p := range ps {
			rx += p.RxBytes
			tx += p.TxBytes
		}
		if err != nil {
			fmt.Printf("  %-6s + %-4s : НЕТ рукопожатия (tx %d, rx %d)\n", c.tun, c.bind, tx, rx)
			fail++
		} else {
			fmt.Printf("  %-6s + %-4s : рукопожатие за %v (tx %d, rx %d)\n", c.tun, c.bind, hs.Round(time.Millisecond), tx, rx)
		}
		dev.Close()
		cancel()
		time.Sleep(time.Second)
	}
	if fail > 0 {
		return 1
	}
	return 0
}

// probeRescan finds a working endpoint with the scanner, reconnects to it with
// fresh devices, then runs a live-like device that rotates its local port.
func probeRescan(t *store.Tunnel, fwmark int) int {
	w := t.Warp
	id := warp.Identity{PrivateKey: w.Account.PrivateKey, PeerKey: w.Account.PeerKey, AddrV4: w.Account.AddrV4}
	p, _ := warp.GetProfile(w.Profile)
	var cands []warp.Candidate
	for _, ep := range warp.RandomEndpoints(2, warp.PrimaryPorts) {
		cands = append(cands, warp.Candidate{Endpoint: ep, Profile: p.Name, Params: p.Params(), Keepalive: p.Keepalive})
	}
	ctx := context.Background()
	start := time.Now()
	res := warp.Scan(ctx, id, cands, warp.ScanOptions{Want: 1, Fwmark: fwmark})
	if len(res) == 0 || !res[0].OK {
		fmt.Println("сканер не нашёл рабочих эндпоинтов")
		return 1
	}
	ep := res[0].Endpoint
	fmt.Printf("сканер: %s OK за %.0f с (рукопож. %.0f мс, RTT %.0f мс)\n", ep, time.Since(start).Seconds(), res[0].Handshake, res[0].RTT)
	ok := 0
	for i := 1; i <= 8; i++ {
		r := warp.Scan(ctx, id, []warp.Candidate{{Endpoint: ep, Profile: p.Name, Params: p.Params(), Keepalive: p.Keepalive}}, warp.ScanOptions{Fwmark: fwmark, Timeout: 6 * time.Second})
		s := "OK"
		if !r[0].OK {
			s = r[0].Err
		} else {
			ok++
		}
		fmt.Printf("  новое устройство %d: %s\n", i, s)
	}
	fmt.Printf("успешно %d из 8 новых устройств (каждое со своим портом)\n", ok)

	fmt.Println("живое устройство (kernel + std) со сменой порта каждые 6 с:")
	addrs := []netip.Prefix{netip.MustParsePrefix(withSlash(w.Account.AddrV4))}
	td, err := engine.CreateKernelTun("awgprobe0", 1280, addrs)
	if err != nil {
		fmt.Println("  TUN:", err)
		return 1
	}
	cfg := warp.BuildConfig(id, ep, p.Params(), p.Keepalive, 1280)
	cfg.DropServerSide()
	dev, err := engine.OpenBind(ctx, "probe-live", td, conn.NewDefaultBind(), cfg, fwmark, nil, !engine.Verbose)
	if err != nil {
		fmt.Println("  open:", err)
		return 1
	}
	defer dev.Close()
	for i := 1; i <= 10; i++ {
		if _, err := dev.WaitHandshake(ctx, 6*time.Second); err == nil {
			fmt.Printf("  рукопожатие на попытке %d (портов сменено: %d)\n", i, i-1)
			return 0
		}
		fmt.Printf("  попытка %d: нет, меняю порт\n", i)
		if err := dev.Rebind(); err != nil {
			fmt.Println("  rebind:", err)
		}
	}
	return 1
}

func withSlash(a string) string {
	for _, c := range a {
		if c == '/' {
			return a
		}
	}
	return a + "/32"
}
