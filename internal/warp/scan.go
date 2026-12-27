package warp

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/memtun"
)

// IPv4 pools and ports (from vernette/warpscout).
var Pools = []string{
	"162.159.192.0/24", "162.159.195.0/24",
	"188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
	"8.6.112.0/24", "8.34.70.0/24", "8.34.146.0/24", "8.35.211.0/24",
	"8.39.125.0/24", "8.39.204.0/24", "8.39.214.0/24", "8.47.69.0/24",
}

var PrimaryPorts = []int{2408, 500, 1701, 4500}

var ExtendedPorts = []int{854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955,
	968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854,
	4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886}

// RandomEndpoints samples perPool random hosts from each pool for every port.
func RandomEndpoints(perPool int, ports []int) []string {
	var out []string
	for _, cidr := range Pools {
		p := netip.MustParsePrefix(cidr)
		base := p.Addr().As4()
		seen := map[byte]bool{}
		for i := 0; i < perPool && len(seen) < 254; {
			h := byte(1 + rand.IntN(254))
			if seen[h] {
				continue
			}
			seen[h] = true
			i++
			a := base
			a[3] = h
			for _, port := range ports {
				out = append(out, net.JoinHostPort(netip.AddrFrom4(a).String(), fmt.Sprint(port)))
			}
		}
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// Identity is what the scanner needs to talk to WARP.
type Identity struct {
	PrivateKey string
	PeerKey    string
	AddrV4     string
}

// Identity returns the part of an account a tunnel needs.
func (a *Account) Identity() Identity {
	return Identity{PrivateKey: a.PrivateKey, PeerKey: a.PeerKey, AddrV4: a.AddrV4}
}

// Candidate is one endpoint+recipe combination.
type Candidate struct {
	Endpoint string `json:"endpoint"`
	Profile  string `json:"profile"`
	Mask     string `json:"mask,omitempty"` // SNI of a QUIC I1, if any
	Recipe   Recipe `json:"-"`
}

// Result of probing one candidate.
type Result struct {
	Candidate
	OK        bool    `json:"ok"`
	Handshake float64 `json:"handshake_ms"`
	RTT       float64 `json:"rtt_ms"`
	Loss      float64 `json:"loss"`
	Err       string  `json:"err,omitempty"`
}

// ScanOptions tunes a scan.
type ScanOptions struct {
	Concurrency int
	Timeout     time.Duration // handshake timeout
	PingTarget  netip.Addr
	PingCount   int
	Want        int // stop after this many good results (0 = scan all)
	Fwmark      int
	MaxLoss     float64
	// Hold: after the first successful ping, wait until this long after the
	// handshake and ping again. Some DPI lets a WireGuard flow run for a few
	// seconds and then cuts it. 0 = default 8 s, <0 = off.
	Hold     time.Duration
	Progress func(done, total, good int)
}

// Scan probes candidates in parallel using in-memory devices and returns
// results sorted best first (OK, then lowest loss, then RTT).
func Scan(ctx context.Context, id Identity, cands []Candidate, o ScanOptions) []Result {
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Timeout <= 0 {
		o.Timeout = 2500 * time.Millisecond
	}
	if !o.PingTarget.IsValid() {
		o.PingTarget = netip.MustParseAddr("1.1.1.1")
	}
	if o.PingCount <= 0 {
		o.PingCount = 4
	}
	if o.MaxLoss == 0 {
		o.MaxLoss = 0.5
	}
	if o.Hold == 0 {
		o.Hold = 8 * time.Second
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		results []Result
		good    int
		done    int
	)
	jobs := make(chan Candidate)
	var wg sync.WaitGroup
	for i := 0; i < o.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				r := probe(ctx, id, c, o)
				mu.Lock()
				results = append(results, r)
				done++
				if r.OK {
					good++
				}
				if o.Progress != nil {
					o.Progress(done, len(cands), good)
				}
				if o.Want > 0 && good >= o.Want {
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, c := range cands {
		select {
		case jobs <- c:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool { return Better(results[i], results[j]) })
	return results
}

// Better orders results: OK first, then by loss, then by RTT.
func Better(a, b Result) bool {
	if a.OK != b.OK {
		return a.OK
	}
	if a.Loss != b.Loss {
		return a.Loss < b.Loss
	}
	return a.RTT < b.RTT
}

// buildConfig assembles a WARP config for an identity, endpoint and params.
func buildConfig(id Identity, endpoint string, params map[string]string, keepalive string, mtu int) *awgconf.Config {
	cfg := &awgconf.Config{}
	cfg.Interface.PrivateKey = id.PrivateKey
	addr := id.AddrV4
	if addr != "" && !containsSlash(addr) {
		addr += "/32"
	}
	if addr != "" {
		cfg.Interface.Address = []string{addr}
	}
	cfg.Interface.DNS = []string{"1.1.1.1", "1.0.0.1"}
	if mtu <= 0 {
		mtu = 1280
	}
	cfg.Interface.MTU = mtu
	cfg.Interface.AWG = map[string]string{}
	for k, v := range params {
		cfg.Interface.AWG[k] = v
	}
	if keepalive == "" {
		keepalive = "25"
	}
	cfg.Peers = []awgconf.Peer{{
		PublicKey:           id.PeerKey,
		Endpoint:            endpoint,
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: keepalive,
	}}
	return cfg
}

func containsSlash(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return true
		}
	}
	return false
}

func probe(ctx context.Context, id Identity, c Candidate, o ScanOptions) Result {
	r := Result{Candidate: c}
	if ctx.Err() != nil {
		r.Err = "отменено"
		return r
	}
	src, err := netip.ParsePrefix(withMask(id.AddrV4))
	if err != nil {
		r.Err = "адрес: " + err.Error()
		return r
	}
	cfg := c.Recipe.Config(id, c.Endpoint, 1280)
	mt := memtun.New(1280)
	dev, err := engine.Open(ctx, "scan", mt, cfg, o.Fwmark, map[int]string{0: c.Endpoint}, true)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	defer dev.Close()
	hs, err := dev.WaitHandshake(ctx, o.Timeout)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	hsAt := time.Now()
	r.Handshake = float64(hs.Microseconds()) / 1000
	pr := mt.Ping(ctx, src.Addr(), o.PingTarget, o.PingCount, 200*time.Millisecond, 1500*time.Millisecond)
	r.Loss = pr.Loss()
	r.RTT = float64(pr.AvgRTT().Microseconds()) / 1000
	if pr.Recv == 0 {
		r.Err = "рукопожатие есть, но трафик не проходит"
		return r
	}
	r.OK = r.Loss <= o.MaxLoss
	if !r.OK {
		r.Err = fmt.Sprintf("потери %.0f%%", r.Loss*100)
		return r
	}
	if o.Hold > 0 {
		if wait := o.Hold - time.Since(hsAt); wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				r.OK, r.Err = false, "отменено"
				return r
			}
		}
		pr2 := mt.Ping(ctx, src.Addr(), o.PingTarget, 3, 200*time.Millisecond, 1500*time.Millisecond)
		if pr2.Recv == 0 {
			r.OK = false
			r.Err = fmt.Sprintf("обрыв через %.0f с (вероятно, DPI)", o.Hold.Seconds())
		}
	}
	return r
}

func withMask(a string) string {
	if containsSlash(a) {
		return a
	}
	return a + "/32"
}
