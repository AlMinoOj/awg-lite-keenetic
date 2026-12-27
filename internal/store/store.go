// Package store persists tunnels and settings as a JSON file.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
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
	MaskDomains []string `json:"mask_domains"`

	// Log limits: the log file is rotated at LogMaxKB, LogFiles files are
	// kept (current + archives), the panel keeps EventsMax recent events.
	LogMaxKB  int `json:"log_max_kb"`
	LogFiles  int `json:"log_files"`
	EventsMax int `json:"events_max"`

	// KeeneticOff disables registering tunnels in the Keenetic firmware as
	// OpkgTun interfaces (name, address and DNS visible to it and to firc).
	KeeneticOff bool `json:"keenetic_off"`
}

// Log limit bounds.
const (
	LogMaxKBMin, LogMaxKBMax   = 64, 10240
	LogFilesMin, LogFilesMax   = 1, 5
	EventsMaxMin, EventsMaxMax = 50, 2000
)

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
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

// Normalize fills zero values with defaults.
func (s *Settings) Normalize() {
	d := Defaults()
	if s.Listen == "" {
		s.Listen = d.Listen
	}
	if s.IntervalSec <= 0 {
		s.IntervalSec = d.IntervalSec
	}
	if s.RTTMaxMs <= 0 {
		s.RTTMaxMs = d.RTTMaxMs
	}
	if s.RTTFactor <= 0 {
		s.RTTFactor = d.RTTFactor
	}
	if s.LossMaxPct <= 0 {
		s.LossMaxPct = d.LossMaxPct
	}
	if s.HandshakeMaxSec <= 0 {
		s.HandshakeMaxSec = d.HandshakeMaxSec
	}
	if s.FailCount <= 0 {
		s.FailCount = d.FailCount
	}
	if s.CooldownSec < 0 {
		s.CooldownSec = d.CooldownSec
	}
	if s.ProbeTarget == "" || CheckProbeTarget(s.ProbeTarget) != nil {
		s.ProbeTarget = d.ProbeTarget
	}
	if s.ProbeCount <= 0 {
		s.ProbeCount = d.ProbeCount
	}
	if s.ScanPerPool <= 0 {
		s.ScanPerPool = d.ScanPerPool
	}
	if s.ScanConcurrency <= 0 || s.ScanConcurrency > 16 {
		s.ScanConcurrency = d.ScanConcurrency
	}
	if s.ScanTimeoutMs <= 0 {
		s.ScanTimeoutMs = d.ScanTimeoutMs
	}
	if s.LogMaxKB <= 0 {
		s.LogMaxKB = d.LogMaxKB
	}
	if s.LogFiles <= 0 {
		s.LogFiles = d.LogFiles
	}
	if s.EventsMax <= 0 {
		s.EventsMax = d.EventsMax
	}
	s.LogMaxKB = clamp(s.LogMaxKB, LogMaxKBMin, LogMaxKBMax)
	s.LogFiles = clamp(s.LogFiles, LogFilesMin, LogFilesMax)
	s.EventsMax = clamp(s.EventsMax, EventsMaxMin, EventsMaxMax)
	var rot []string
	for _, n := range s.RotateProfiles {
		if _, ok := warp.GetProfile(n); ok && !warp.IsLegacy(n) {
			rot = append(rot, n)
		}
	}
	if len(rot) == 0 {
		rot = d.RotateProfiles
	}
	s.RotateProfiles = rot
	warp.SetMaskDomains(s.MaskDomains)
	s.MaskDomains = nil
	if custom := warp.MaskDomains(); len(custom) != len(warp.DefaultMaskDomains()) || !sameList(custom, warp.DefaultMaskDomains()) {
		s.MaskDomains = custom
	}
}

func sameList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// WarpInfo is WARP-specific tunnel state.
type WarpInfo struct {
	Account warp.Account `json:"account"`
	// Profile is the current base profile ("imported" for imported configs).
	Profile string `json:"profile"`
	// Params are the concrete AWG params generated for Profile.
	Params map[string]string `json:"params"`
	// Overrides are user-set params mixed on top of Params; "" deletes a param.
	// Pseudo-key "keepalive" overrides PersistentKeepalive.
	Overrides     map[string]string `json:"overrides,omitempty"`
	Keepalive     string            `json:"keepalive"`
	Endpoint      string            `json:"endpoint"`
	GoodEndpoints []string          `json:"good_endpoints,omitempty"`
	// MaskMode limits scans and healing to one I1 disguise: "quic" (real
	// site's QUIC Initial) or "webrtc" (ICE check of a call); "" means as
	// the profile generates it.
	MaskMode string `json:"mask_mode,omitempty"`
}

// Tunnel is a persisted tunnel.
type Tunnel struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Iface    string `json:"iface"`
	Kind     string `json:"kind"` // import | warp
	Enabled  bool   `json:"enabled"`
	MTU      int    `json:"mtu,omitempty"`
	Monitor  bool   `json:"monitor"`
	AutoHeal bool   `json:"auto_heal"`
	// DNS are IPv4 resolvers bound to the tunnel's firmware interface; empty
	// means the default (WARP's 1.1.1.1/1.0.0.1, or DNS from the config).
	DNS     []string        `json:"dns,omitempty"`
	Config  *awgconf.Config `json:"config,omitempty"` // for kind=import
	Warp    *WarpInfo       `json:"warp,omitempty"`
	Created time.Time       `json:"created"`
}

// State is the whole persisted state.
type State struct {
	Settings Settings  `json:"settings"`
	Tunnels  []*Tunnel `json:"tunnels"`
}

// Store guards State and its file.
type Store struct {
	path string
	mu   sync.Mutex
	st   State
}

// Open loads (or initialises) the state file.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	s.st.Settings = Defaults()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &s.st); err != nil {
			return nil, err
		}
	}
	s.st.Settings.Normalize()
	return s, nil
}

// Update runs fn under lock and saves the result.
func (s *Store) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.st); err != nil {
		return err
	}
	return s.saveLocked()
}

// View runs fn under lock (read only).
func (s *Store) View(fn func(st *State)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.st)
}

// Settings returns a copy of the settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Settings
}

// Tunnel returns a deep copy of a tunnel.
func (s *Store) Tunnel(id string) (*Tunnel, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.st.Tunnels {
		if t.ID == id {
			return deepCopy(t), true
		}
	}
	return nil, false
}

// Tunnels returns deep copies of all tunnels.
func (s *Store) Tunnels() []*Tunnel {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Tunnel, 0, len(s.st.Tunnels))
	for _, t := range s.st.Tunnels {
		out = append(out, deepCopy(t))
	}
	return out
}

// PutTunnel inserts or replaces a tunnel by ID.
func (s *Store) PutTunnel(t *Tunnel) error {
	return s.Update(func(st *State) error {
		c := deepCopy(t)
		for i, x := range st.Tunnels {
			if x.ID == t.ID {
				st.Tunnels[i] = c
				return nil
			}
		}
		st.Tunnels = append(st.Tunnels, c)
		return nil
	})
}

// DeleteTunnel removes a tunnel.
func (s *Store) DeleteTunnel(id string) error {
	return s.Update(func(st *State) error {
		for i, x := range st.Tunnels {
			if x.ID == id {
				st.Tunnels = append(st.Tunnels[:i], st.Tunnels[i+1:]...)
				return nil
			}
		}
		return errors.New("туннель не найден")
	})
}

func deepCopy(t *Tunnel) *Tunnel {
	b, _ := json.Marshal(t)
	var c Tunnel
	_ = json.Unmarshal(b, &c)
	return &c
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(&s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	// make the rename itself durable; not every filesystem supports this
	if d, err := os.Open(filepath.Dir(s.path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// writeSynced writes a file and waits until it is on disk, so that a power cut
// right after the rename cannot leave an empty state file.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}
