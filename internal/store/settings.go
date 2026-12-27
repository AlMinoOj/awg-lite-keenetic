package store

import (
	"errors"
	"fmt"
	"net"
	"net/url"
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

	Fwmark int `json:"fwmark"`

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
	if s.APIProxy != "" {
		u, err := url.Parse(s.APIProxy)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h" {
			return errors.New("прокси для API: нужен вид http://адрес:порт или socks5://адрес:порт")
		}
	}
	return nil
}

// Normalize puts every value into its valid range and says what it changed.
// Missing texts and lists silently become the defaults.
func (s *Settings) Normalize() (fixed []string) {
	d := Defaults()
	within(&fixed, "интервал проверки", &s.IntervalSec, d.IntervalSec, 1, 3600)
	within(&fixed, "порог RTT", &s.RTTMaxMs, d.RTTMaxMs, 1, 60000)
	within(&fixed, "RTT от базового", &s.RTTFactor, d.RTTFactor, 1, 1000)
	within(&fixed, "порог потерь", &s.LossMaxPct, 1, 1, 100) // 0 means "no loss at all"
	within(&fixed, "возраст рукопожатия", &s.HandshakeMaxSec, d.HandshakeMaxSec, 1, 86400)
	within(&fixed, "плохих проверок подряд", &s.FailCount, d.FailCount, 1, 1000)
	within(&fixed, "пауза между заменами", &s.CooldownSec, d.CooldownSec, 0, 86400)
	within(&fixed, "пакетов на проверку", &s.ProbeCount, d.ProbeCount, 1, 100)
	within(&fixed, "хостов на подсеть", &s.ScanPerPool, d.ScanPerPool, 1, 50)
	within(&fixed, "параллельность сканера", &s.ScanConcurrency, d.ScanConcurrency, 1, 16)
	within(&fixed, "таймаут рукопожатия", &s.ScanTimeoutMs, d.ScanTimeoutMs, 100, 60000)
	within(&fixed, "размер лога", &s.LogMaxKB, d.LogMaxKB, 64, 10240)
	within(&fixed, "файлов лога", &s.LogFiles, d.LogFiles, 1, 5)
	within(&fixed, "событий в панели", &s.EventsMax, d.EventsMax, 50, 2000)

	if s.Listen == "" {
		s.Listen = d.Listen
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

// within moves *v into lo..hi and notes the change. Zero and less become def
// where they are not allowed: people type 0 for "as usual", not for "as strict
// as possible".
func within[T int | float64](fixed *[]string, name string, v *T, def, lo, hi T) {
	n := min(max(*v, lo), hi)
	if *v <= 0 && lo > 0 {
		n = def
	}
	if n != *v {
		*fixed = append(*fixed, fmt.Sprintf("%s: %v заменено на %v", name, *v, n))
		*v = n
	}
}
