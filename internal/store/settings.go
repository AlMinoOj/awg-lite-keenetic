package store

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"

	"awg-lite/internal/warp"
)

// Settings are global monitor/scanner settings.
type Settings struct {
	Listen string `json:"listen"`

	IntervalSec     int     `json:"interval_sec"`
	RTTMaxMs        int     `json:"rtt_max_ms"`
	RTTFactor       float64 `json:"rtt_factor"`
	LossMaxPct      int     `json:"loss_max_pct"`
	HandshakeMaxSec int     `json:"handshake_max_sec"`
	FailCount       int     `json:"fail_count"`
	CooldownSec     int     `json:"cooldown_sec"`
	ProbeTarget     string  `json:"probe_target"`
	ProbeCount      int     `json:"probe_count"`

	Fwmark int64 `json:"fwmark"` // 0 = none; see Mark

	ScanPerPool       int      `json:"scan_per_pool"`
	ScanConcurrency   int      `json:"scan_concurrency"`
	ScanTimeoutMs     int      `json:"scan_timeout_ms"`
	ScanExtendedPorts bool     `json:"scan_extended_ports"`
	RotateProfiles    []string `json:"rotate_profiles"`
	Reregister        bool     `json:"reregister"`

	// Cloudflare API access (registration). The API host is often blocked by SNI.
	APIProxy      string `json:"api_proxy"`       // http:// or socks5:// (optional)
	APIIface      string `json:"api_iface"`       // send API requests through this interface (optional)
	APINoFragment bool   `json:"api_no_fragment"` // disable ClientHello fragmentation

	// MaskDomains are SNIs for the QUIC I1 mask; empty means the built-in pool.
	MaskDomains warp.Domains `json:"mask_domains"`

	// Log limits: the log file is rotated at LogMaxKB, LogFiles files are
	// kept (current + archives), the panel keeps EventsMax recent events.
	LogMaxKB  int `json:"log_max_kb"`
	LogFiles  int `json:"log_files"`
	EventsMax int `json:"events_max"`

	// KeeneticOff disables registering tunnels in the Keenetic firmware as
	// OpkgTun interfaces (name, address and DNS visible to it and to firc).
	KeeneticOff bool `json:"keenetic_off"`
}

// APIOptions converts settings to warp.APIOptions.
func (s Settings) APIOptions() warp.APIOptions {
	return warp.APIOptions{Proxy: s.APIProxy, Iface: s.APIIface, Fragment: !s.APINoFragment}
}

// Defaults returns the default settings.
func Defaults() Settings {
	return Settings{
		Listen:          ":2223",
		IntervalSec:     10,
		RTTMaxMs:        300,
		RTTFactor:       3,
		LossMaxPct:      30,
		HandshakeMaxSec: 180,
		FailCount:       3,
		CooldownSec:     60,
		ProbeTarget:     "1.1.1.1",
		ProbeCount:      5,
		ScanPerPool:     2,
		ScanConcurrency: 4,
		ScanTimeoutMs:   2500,
		RotateProfiles:  warp.ProfileNames(),
		Reregister:      true,
		LogMaxKB:        512,
		LogFiles:        2,
		EventsMax:       300,
	}
}

// CheckProbeTarget reports whether s can be pinged: probes are IPv4 only, so
// it must be an IPv4 address or a domain.
func CheckProbeTarget(s string) error {
	if strings.ContainsAny(s, ":/ \t") {
		return errors.New("цель ping: укажите IPv4-адрес или домен, без порта (IPv6 не поддерживается)")
	}
	return nil
}

// Check reports settings that cannot be corrected without guessing.
func (s Settings) Check() error {
	if err := CheckProbeTarget(s.ProbeTarget); err != nil {
		return err
	}
	if s.Listen != "" {
		n := 0
		_, port, err := net.SplitHostPort(s.Listen)
		if err == nil {
			n, err = net.LookupPort("tcp", port)
		}
		if err != nil || n == 0 {
			return errors.New("адрес веб-интерфейса: нужен вид :2223 или 192.168.1.1:2223")
		}
	}
	if !fwmarkOK(s.Fwmark) {
		return errors.New("fwmark: нужно число от 0 (выключено) до 4294967295")
	}
	if s.APIProxy != "" {
		u, err := url.Parse(s.APIProxy)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h" {
			return errors.New("прокси для API: нужен вид http://адрес:порт или socks5://адрес:порт")
		}
	}
	return nil
}

func fwmarkOK(m int64) bool { return m >= 0 && m <= math.MaxUint32 }

// Mark is the fwmark of the tunnels' own sockets.
func (s Settings) Mark() uint32 { return uint32(s.Fwmark) }

// Limit is the valid range of a number in the settings.
type Limit struct {
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Default float64 `json:"default"`
}

// number is one numeric setting. This table is the only place that knows the
// ranges: Normalize applies them, and the panel gets them through Limits.
type number struct {
	key, name string
	i         *int // one of the two
	f         *float64
	Limit
	zero float64 // what 0 and less become where they are not allowed
}

func (s *Settings) numbers() []number {
	d := Defaults()
	i := func(key, name string, v *int, def, lo, hi int) number {
		return number{key: key, name: name, i: v, Limit: Limit{float64(lo), float64(hi), float64(def)}, zero: float64(def)}
	}
	loss := i("loss_max_pct", "порог потерь", &s.LossMaxPct, d.LossMaxPct, 1, 100)
	loss.zero = 1 // here 0 has a meaning, "no loss at all"; elsewhere people type it for "as usual"
	return []number{
		i("interval_sec", "интервал проверки", &s.IntervalSec, d.IntervalSec, 1, 3600),
		i("rtt_max_ms", "порог RTT", &s.RTTMaxMs, d.RTTMaxMs, 1, 60000),
		{key: "rtt_factor", name: "RTT от базового", f: &s.RTTFactor, Limit: Limit{1, 1000, d.RTTFactor}, zero: d.RTTFactor},
		loss,
		i("handshake_max_sec", "возраст рукопожатия", &s.HandshakeMaxSec, d.HandshakeMaxSec, 1, 86400),
		i("fail_count", "плохих проверок подряд", &s.FailCount, d.FailCount, 1, 1000),
		i("cooldown_sec", "пауза между заменами", &s.CooldownSec, d.CooldownSec, 0, 86400),
		i("probe_count", "пакетов на проверку", &s.ProbeCount, d.ProbeCount, 1, 100),
		i("scan_per_pool", "хостов на подсеть", &s.ScanPerPool, d.ScanPerPool, 1, 50),
		i("scan_concurrency", "параллельность сканера", &s.ScanConcurrency, d.ScanConcurrency, 1, 16),
		i("scan_timeout_ms", "таймаут рукопожатия", &s.ScanTimeoutMs, d.ScanTimeoutMs, 100, 60000),
		i("log_max_kb", "размер лога", &s.LogMaxKB, d.LogMaxKB, 64, 10240),
		i("log_files", "файлов лога", &s.LogFiles, d.LogFiles, 1, 5),
		i("events_max", "событий в панели", &s.EventsMax, d.EventsMax, 50, 2000),
	}
}

// Limits returns the ranges by JSON key.
func Limits() map[string]Limit {
	out := map[string]Limit{"fwmark": {0, math.MaxUint32, 0}}
	for _, n := range new(Settings).numbers() {
		out[n.key] = n.Limit
	}
	return out
}

// fit moves the number into its range and returns a note if it had to.
func (n number) fit() string {
	v := 0.0
	if n.i != nil {
		v = float64(*n.i)
	} else {
		v = *n.f
	}
	good := min(max(v, n.Min), n.Max)
	if v <= 0 && n.Min > 0 {
		good = n.zero
	}
	if good == v {
		return ""
	}
	if n.i != nil {
		*n.i = int(good)
	} else {
		*n.f = good
	}
	text := func(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }
	return fmt.Sprintf("%s: %s заменено на %s", n.name, text(v), text(good))
}

// Normalize puts every value into its valid range and says what it changed.
// Missing texts and lists silently become the defaults.
func (s *Settings) Normalize() (fixed []string) {
	d := Defaults()
	for _, n := range s.numbers() {
		if note := n.fit(); note != "" {
			fixed = append(fixed, note)
		}
	}
	if s.Listen == "" {
		s.Listen = d.Listen
	}
	if !fwmarkOK(s.Fwmark) { // saved by an older version; no tunnel starts with it
		s.Fwmark = 0
		fixed = append(fixed, "fwmark: неверное значение убрано")
	}
	if s.ProbeTarget == "" || CheckProbeTarget(s.ProbeTarget) != nil {
		s.ProbeTarget = d.ProbeTarget
	}
	var rot []string
	for _, n := range s.RotateProfiles {
		if _, ok := warp.GetProfile(n); ok && !warp.IsLegacy(n) {
			rot = append(rot, n)
		}
	}
	if len(rot) == 0 {
		rot = d.RotateProfiles
		fixed = append(fixed, "профили для ротации: не выбран ни один, включены все")
	}
	s.RotateProfiles = rot
	var bad []string
	if s.MaskDomains, bad = warp.CleanDomains(s.MaskDomains); len(bad) > 0 {
		more := ""
		if len(bad) > 5 {
			bad, more = bad[:5], " и другие"
		}
		fixed = append(fixed, "убрано из доменов для маски (не домены): "+strings.Join(bad, ", ")+more)
	}
	return fixed
}
