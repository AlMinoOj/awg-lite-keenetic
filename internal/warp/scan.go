package warp

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/engine"
	"awg-lite/internal/health"
	"awg-lite/internal/memtun"
	"awg-lite/internal/pkt"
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

// cidr is the tunnel address with its mask; the registration gives a bare one.
func (id Identity) cidr() string {
	if strings.Contains(id.AddrV4, "/") {
		return id.AddrV4
	}
	return id.AddrV4 + "/32"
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
	Slow      bool    `json:"slow,omitempty"` // works, but over the RTT limit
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
	Fwmark      uint32
	Limits      health.Limits // what a good result is
	Hold        time.Duration // see health.Limits.Try; 0 = default
	Progress    func(done, total, good int)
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
	if o.Limits == (health.Limits{}) {
		o.Limits = health.Limits{Loss: 0.5, RTT: math.MaxFloat64}
	}
	if o.Hold == 0 {
		o.Hold = health.Hold
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		results []Result
		good    int
		slow    int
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
				switch {
				case r.OK && r.Slow:
					slow++
				case r.OK:
					good++
				}
				if o.Progress != nil {
					o.Progress(done, len(cands), good+slow)
				}
				// where everything is slow, looking on would take minutes
				if o.Want > 0 && (good >= o.Want || slow >= 3*o.Want) {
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

// Better orders results: OK first, then those within the RTT limit, then by
// loss, then by RTT.
func Better(a, b Result) bool {
	if a.OK != b.OK {
		return a.OK
	}
	if a.Slow != b.Slow {
		return b.Slow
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
	if id.AddrV4 != "" {
		cfg.Interface.Address = []string{id.cidr()}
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

func probe(ctx context.Context, id Identity, c Candidate, o ScanOptions) Result {
	r := Result{Candidate: c}
	if ctx.Err() != nil {
		r.Err = "отменено"
		return r
	}
	src, err := netip.ParsePrefix(id.cidr())
	if err != nil {
		r.Err = "адрес: " + err.Error()
		return r
	}
	cfg := c.Recipe.Config(id, c.Endpoint, 1280)
	eps, err := engine.ResolveEndpoints(ctx, cfg) // a lookup only if the user gave a name
	if err != nil {
		r.Err = err.Error()
		return r
	}
	mt := memtun.New(1280)
	dev, err := engine.Open("scan", mt, cfg, o.Fwmark, eps, true)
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
	r.Handshake = float64(hs.Microseconds()) / 1000
	t := o.Limits.Try(ctx, o.Hold, o.PingCount, func(n int) (pkt.PingResult, error) {
		return mt.Ping(ctx, src.Addr(), o.PingTarget, n, health.PingInterval, health.PingTimeout), nil
	})
	r.OK, r.Slow, r.Loss, r.RTT, r.Err = t.Works, t.Slow, t.Loss, t.RTT, t.Problem
	return r
}
