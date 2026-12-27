// Package engine runs AmneziaWG devices (amneziawg-go, userspace) on top of a
// kernel TUN interface or an in-memory TUN.
package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"awg-lite/internal/awgconf"
)

// Device is a running AmneziaWG device.
type Device struct {
	dev *device.Device

	mu      sync.Mutex
	closed  bool
	counted bool // in the memory limit, see ManageMemory
}

// Verbose enables amneziawg-go debug logs.
var Verbose bool

func newLogger(name string) *device.Logger {
	l := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	prefix := "[" + name + "] "
	l.Errorf = func(f string, a ...any) { log.Printf(prefix+"awg: "+f, a...) }
	if Verbose {
		l.Verbosef = func(f string, a ...any) { log.Printf(prefix+"awg: "+f, a...) }
	}
	return l
}

// Open starts a device on the given TUN and applies cfg. quiet devices
// (scanner probes) get no logs and the low-memory LiteBind.
func Open(name string, t tun.Device, cfg *awgconf.Config, fwmark uint32, endpoints map[int]string, quiet bool) (*Device, error) {
	var bind conn.Bind = conn.NewDefaultBind()
	if quiet {
		bind = NewLiteBind()
	}
	return OpenBind(name, t, bind, cfg, fwmark, endpoints, quiet)
}

// OpenBind is Open with an explicit UDP bind.
func OpenBind(name string, t tun.Device, bind conn.Bind, cfg *awgconf.Config, fwmark uint32, endpoints map[int]string, quiet bool) (*Device, error) {
	var logger *device.Logger
	if quiet {
		logger = &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	} else {
		logger = newLogger(name)
	}
	d := &Device{counted: !quiet}
	if d.counted {
		countTunnels(1)
	}
	if quiet { // a handful of packets: no limit needed, and no batches
		d.dev = device.NewDevice(t, bind, logger)
	} else {
		d.dev = newDevice(t, bind, logger)
	}
	if err := d.Apply(cfg, fwmark, endpoints); err != nil {
		d.Close()
		return nil, err
	}
	if err := d.dev.Up(); err != nil {
		d.Close()
		return nil, fmt.Errorf("up: %w", err)
	}
	return d, nil
}

// Apply replaces the whole device config (params + peers) without touching the
// TUN interface. endpoints are the peers' resolved addresses (index → ip:port),
// see ResolveEndpoints: Apply itself never waits for DNS.
func (d *Device) Apply(cfg *awgconf.Config, fwmark uint32, endpoints map[int]string) error {
	for i, p := range cfg.Peers {
		if p.Endpoint != "" && endpoints[i] == "" {
			return fmt.Errorf("адрес эндпоинта %s неизвестен", p.Endpoint)
		}
	}
	devPart, err := cfg.DeviceUAPI(fwmark)
	if err != nil {
		return err
	}
	peerPart, err := cfg.PeerUAPI(endpoints)
	if err != nil {
		return err
	}
	if err := d.dev.IpcSet(devPart + peerPart); err != nil {
		return fmt.Errorf("применение конфигурации: %w", err)
	}
	return nil
}

// Close stops the device (and closes its TUN).
func (d *Device) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	d.dev.Close()
	if d.counted {
		countTunnels(-1)
	}
}

// PeerStats is runtime info for one peer.
type PeerStats struct {
	PublicKey     string    `json:"public_key"`
	Endpoint      string    `json:"endpoint"`
	LastHandshake time.Time `json:"last_handshake"`
	RxBytes       uint64    `json:"rx_bytes"`
	TxBytes       uint64    `json:"tx_bytes"`
}

// Stats returns per-peer runtime info.
func (d *Device) Stats() ([]PeerStats, error) {
	s, err := d.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	return parseStats(s), nil
}

func parseStats(s string) []PeerStats {
	var out []PeerStats
	var cur *PeerStats
	var sec, nsec int64
	flush := func() {
		if cur != nil {
			if sec > 0 {
				cur.LastHandshake = time.Unix(sec, nsec)
			}
			out = append(out, *cur)
		}
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur = &PeerStats{PublicKey: awgconf.KeyB64(v)}
			sec, nsec = 0, 0
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	flush()
	return out
}

// LastHandshake returns the most recent handshake over all peers.
func (d *Device) LastHandshake() time.Time {
	st, err := d.Stats()
	if err != nil {
		return time.Time{}
	}
	var t time.Time
	for _, p := range st {
		if p.LastHandshake.After(t) {
			t = p.LastHandshake
		}
	}
	return t
}

// WaitHandshake polls until any peer completes a handshake.
func (d *Device) WaitHandshake(ctx context.Context, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	for {
		if !d.LastHandshake().IsZero() {
			return time.Since(start), nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-deadline.C:
			return 0, errors.New("нет рукопожатия")
		case <-tick.C:
		}
	}
}

// Resolver used for endpoint hostnames; falls back to public DNS when the
// system resolver fails (common on fresh Entware installs).
var fallbackDNS = []string{"1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53"}

// LookupIPv4 resolves a host to IPv4 addresses.
func LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	try := func(r *net.Resolver) ([]netip.Addr, error) {
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ips, err := r.LookupNetIP(c, "ip4", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errors.New("нет IPv4-адресов")
		}
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		return ips, nil
	}
	ips, err := try(net.DefaultResolver)
	if err == nil {
		return ips, nil
	}
	for _, srv := range fallbackDNS {
		srv := srv
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dl net.Dialer
			return dl.DialContext(ctx, "udp", srv)
		}}
		if ips, err2 := try(r); err2 == nil {
			return ips, nil
		}
	}
	return nil, err
}

// ResolveEndpoint turns host:port into ip:port (IPv4).
func ResolveEndpoint(ctx context.Context, ep string) (string, error) {
	host, port, err := splitEndpoint(ep)
	if err != nil {
		return "", err
	}
	ips, err := LookupIPv4(ctx, host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

func splitEndpoint(ep string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(ep)
	if err != nil || host == "" {
		return "", "", errors.New("нужен вид адрес:порт")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", "", fmt.Errorf("неверный порт %q", port)
	}
	return host, port, nil
}

// ResolveEndpoints resolves the endpoint of every peer, for Apply.
func ResolveEndpoints(ctx context.Context, cfg *awgconf.Config) (map[int]string, error) {
	eps := map[int]string{}
	for i, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		ep, err := ResolveEndpoint(ctx, p.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("эндпоинт %s: %w", p.Endpoint, err)
		}
		eps[i] = ep
	}
	return eps, nil
}

// InterfaceExists reports whether the kernel has a network device.
func InterfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// Rebind moves the device to a fresh random local UDP port. Useful when a
// particular 5-tuple is stuck (load balancer / DPI drops that flow).
func (d *Device) Rebind() error {
	return d.dev.IpcSet("listen_port=0\n")
}
