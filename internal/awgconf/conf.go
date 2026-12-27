// Package awgconf parses and renders WireGuard / AmneziaWG (1.0 … 3.1) configs
// and converts them into the amneziawg-go UAPI format.
package awgconf

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Config is a parsed .conf file.
type Config struct {
	Interface Interface `json:"interface"`
	Peers     []Peer    `json:"peers"`
}

// Interface is the [Interface] section.
type Interface struct {
	PrivateKey string   `json:"private_key"`
	Address    []string `json:"address,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	ListenPort int      `json:"listen_port,omitempty"`
	// AWG holds obfuscation and timing params keyed by UAPI name (jc, s1, h1, i1,
	// content_padding_addition, …). Values are in .conf notation.
	AWG map[string]string `json:"awg,omitempty"`
}

// Peer is a [Peer] section.
type Peer struct {
	PublicKey           string   `json:"public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	PersistentKeepalive string   `json:"persistent_keepalive,omitempty"`
}

// Param describes one AWG device parameter.
type Param struct {
	Conf string // spelling in .conf
	UAPI string // UAPI key
	Kind string // int, range, chain, key, bool
	// ServerSide params must match on both ends. They are incompatible with
	// Cloudflare WARP (a plain WireGuard server).
	ServerSide bool
	Version    string // AWG version that introduced the param
}

// Params lists every device param supported by amneziawg-go v3, in render order.
var Params = []Param{
	{"Jc", "jc", "int", false, "1.0"},
	{"Jmin", "jmin", "int", false, "1.0"},
	{"Jmax", "jmax", "int", false, "1.0"},
	{"S1", "s1", "int", true, "1.0"},
	{"S2", "s2", "int", true, "1.0"},
	{"S3", "s3", "int", true, "2.0"},
	{"S4", "s4", "int", true, "2.0"},
	{"H1", "h1", "range", true, "1.0"},
	{"H2", "h2", "range", true, "1.0"},
	{"H3", "h3", "range", true, "1.0"},
	{"H4", "h4", "range", true, "1.0"},
	{"I1", "i1", "chain", false, "1.5"},
	{"I2", "i2", "chain", false, "1.5"},
	{"I3", "i3", "chain", false, "1.5"},
	{"I4", "i4", "chain", false, "1.5"},
	{"I5", "i5", "chain", false, "1.5"},
	{"HeaderProtectionKey", "header_protection_key", "key", true, "3.0"},
	{"ContentPaddingAddition", "content_padding_addition", "range", false, "3.0"},
	{"RekeyAfterTime", "rekey_after_time", "range", false, "3.0"},
	{"RekeyTimeout", "rekey_timeout", "range", false, "3.0"},
	{"RejectAfterTime", "reject_after_time", "range", false, "3.0"},
	{"KeepaliveTimeout", "keepalive_timeout", "range", false, "3.0"},
	{"MaxHandshakeAttempts", "max_handshake_attempts", "range", false, "3.0"},
	{"RandomTrailers", "random_trailers", "bool", true, "3.1"},
	{"DisableCookies", "disable_cookies", "bool", false, "3.1"},
}

var byConf = func() map[string]Param {
	m := map[string]Param{}
	for _, p := range Params {
		m[strings.ToLower(p.Conf)] = p
		m[p.UAPI] = p
	}
	return m
}()

// LookupParam finds a param by .conf or UAPI name (case-insensitive).
func LookupParam(name string) (Param, bool) {
	p, ok := byConf[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

// Parse parses a .conf text. Unknown keys are returned as warnings.
func Parse(text string) (*Config, []string, error) {
	cfg := &Config{}
	cfg.Interface.AWG = map[string]string{}
	var warns []string
	section := ""
	var peer *Peer
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, ";") {
			continue
		}
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			section = strings.ToLower(strings.TrimSpace(raw[1 : len(raw)-1]))
			switch section {
			case "interface":
			case "peer":
				cfg.Peers = append(cfg.Peers, Peer{})
				peer = &cfg.Peers[len(cfg.Peers)-1]
			default:
				warns = append(warns, fmt.Sprintf("строка %d: неизвестная секция [%s]", line, section))
			}
			continue
		}
		key, val, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, warns, fmt.Errorf("строка %d: ожидалось key = value", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if key != "i1" && key != "i2" && key != "i3" && key != "i4" && key != "i5" {
			// strip inline comments for ordinary keys
			if i := strings.Index(val, " #"); i >= 0 {
				val = strings.TrimSpace(val[:i])
			}
		}
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.Interface.PrivateKey = val
			case "address":
				cfg.Interface.Address = append(cfg.Interface.Address, splitList(val)...)
			case "dns":
				cfg.Interface.DNS = append(cfg.Interface.DNS, splitList(val)...)
			case "mtu":
				n, err := strconv.Atoi(val)
				if err != nil {
					return nil, warns, fmt.Errorf("строка %d: MTU: %v", line, err)
				}
				cfg.Interface.MTU = n
			case "listenport":
				n, err := strconv.Atoi(val)
				if err != nil {
					return nil, warns, fmt.Errorf("строка %d: ListenPort: %v", line, err)
				}
				cfg.Interface.ListenPort = n
			case "table", "preup", "postup", "predown", "postdown", "saveconfig", "fwmark":
				// routing hooks are intentionally ignored
			default:
				if p, ok := byConf[key]; ok {
					if val != "" {
						cfg.Interface.AWG[p.UAPI] = val
					}
				} else {
					warns = append(warns, fmt.Sprintf("строка %d: параметр %q не поддерживается и пропущен", line, key))
				}
			}
		case "peer":
			switch key {
			case "publickey":
				peer.PublicKey = val
			case "presharedkey":
				peer.PresharedKey = val
			case "endpoint":
				peer.Endpoint = val
			case "allowedips":
				peer.AllowedIPs = append(peer.AllowedIPs, splitList(val)...)
			case "persistentkeepalive":
				peer.PersistentKeepalive = val
			default:
				warns = append(warns, fmt.Sprintf("строка %d: параметр пира %q пропущен", line, key))
			}
		default:
			return nil, warns, fmt.Errorf("строка %d: параметр вне секции", line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, warns, err
	}
	return cfg, warns, cfg.Validate()
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Validate checks required fields and each param by itself; engine.Check tells
// whether the config as a whole will be accepted.
func (c *Config) Validate() error {
	if _, err := KeyHex(c.Interface.PrivateKey); err != nil {
		return fmt.Errorf("PrivateKey: %w", err)
	}
	if len(c.Peers) == 0 {
		return errors.New("нет секции [Peer]")
	}
	for i, p := range c.Peers {
		if _, err := KeyHex(p.PublicKey); err != nil {
			return fmt.Errorf("Peer %d PublicKey: %w", i+1, err)
		}
		if p.PresharedKey != "" {
			if _, err := KeyHex(p.PresharedKey); err != nil {
				return fmt.Errorf("Peer %d PresharedKey: %w", i+1, err)
			}
		}
		if p.PersistentKeepalive != "" && !validRange(p.PersistentKeepalive) {
			return fmt.Errorf("Peer %d PersistentKeepalive: неверное значение %q", i+1, p.PersistentKeepalive)
		}
	}
	for k, v := range c.Interface.AWG {
		if err := ValidateParam(k, v); err != nil {
			return err
		}
	}
	return nil
}

const (
	maxPacket = 65507 // bytes; larger UDP packets cannot be sent
	maxJunk   = 10000 // packets before each handshake; more would stall the library
)

var randomTag = regexp.MustCompile(`<\s*r[cd]?\s+(\d+)`)

// ValidateParam checks one AWG param by itself. Whether the params go together
// is for engine.Check.
func ValidateParam(name, v string) error {
	p, ok := LookupParam(name)
	if !ok {
		return fmt.Errorf("неизвестный параметр %q", name)
	}
	switch p.Kind {
	case "int":
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("%s: ожидалось число, получено %q", p.Conf, v)
		}
		limits := map[string]uint64{"jc": maxJunk, "jmin": maxPacket, "jmax": maxPacket}
		if limit, ok := limits[p.UAPI]; ok && n > limit {
			return fmt.Errorf("%s: слишком много, не больше %d", p.Conf, limit)
		}
	case "range":
		if !validRange(v) {
			return fmt.Errorf("%s: ожидалось число или диапазон a-b, получено %q", p.Conf, v)
		}
	case "bool":
		if _, err := parseBool(v); err != nil {
			return fmt.Errorf("%s: ожидалось true/false, получено %q", p.Conf, v)
		}
	case "key":
		if _, err := KeyHex(v); err != nil {
			return fmt.Errorf("%s: %v", p.Conf, err)
		}
	case "chain":
		if strings.Count(v, "<") != strings.Count(v, ">") {
			return fmt.Errorf("%s: несбалансированные теги <>", p.Conf)
		}
		size := 0
		for _, m := range randomTag.FindAllStringSubmatch(v, -1) {
			n, err := strconv.Atoi(m[1])
			if size += n; err != nil || n > maxPacket || size > maxPacket {
				return fmt.Errorf("%s: пакет получится больше %d байт", p.Conf, maxPacket)
			}
		}
	}
	return nil
}

func validRange(v string) bool {
	parts := strings.Split(v, "-")
	if len(parts) < 1 || len(parts) > 2 {
		return false
	}
	lo, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 32)
	if err != nil {
		return false
	}
	if len(parts) == 2 {
		hi, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
		if err != nil || hi < lo {
			return false
		}
	}
	return true
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off", "":
		return false, nil
	}
	return false, fmt.Errorf("bad bool %q", v)
}

// KeyHex converts a base64 (or hex) 32-byte key into hex.
func KeyHex(k string) (string, error) {
	k = strings.TrimSpace(k)
	if len(k) == 64 {
		if b, err := hex.DecodeString(k); err == nil && len(b) == 32 {
			return k, nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return "", fmt.Errorf("ключ не в base64: %v", err)
	}
	if len(b) != 32 {
		return "", fmt.Errorf("длина ключа %d байт, нужно 32", len(b))
	}
	return hex.EncodeToString(b), nil
}

// KeyB64 converts a hex key from UAPI into base64.
func KeyB64(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	n := *c
	n.Interface.Address = append([]string(nil), c.Interface.Address...)
	n.Interface.DNS = append([]string(nil), c.Interface.DNS...)
	n.Interface.AWG = map[string]string{}
	for k, v := range c.Interface.AWG {
		n.Interface.AWG[k] = v
	}
	n.Peers = make([]Peer, len(c.Peers))
	for i, p := range c.Peers {
		p.AllowedIPs = append([]string(nil), p.AllowedIPs...)
		n.Peers[i] = p
	}
	return &n
}

// Render produces .conf text.
func (c *Config) Render() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.Interface.PrivateKey)
	if len(c.Interface.Address) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(c.Interface.Address, ", "))
	}
	if len(c.Interface.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.Interface.DNS, ", "))
	}
	if c.Interface.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.Interface.MTU)
	}
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.Interface.ListenPort)
	}
	for _, p := range Params {
		if v, ok := c.Interface.AWG[p.UAPI]; ok && v != "" {
			fmt.Fprintf(&b, "%s = %s\n", p.Conf, v)
		}
	}
	for _, p := range c.Peers {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		if len(p.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(p.AllowedIPs, ", "))
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		if p.PersistentKeepalive != "" {
			fmt.Fprintf(&b, "PersistentKeepalive = %s\n", p.PersistentKeepalive)
		}
	}
	return b.String()
}

// DeviceUAPI renders the device-level part of a UAPI "set" (private key, all
// AWG params). Every known param is written: unset params are reset to zero, so
// switching profiles on a live device never leaves stale values behind.
func (c *Config) DeviceUAPI(fwmark uint32) (string, error) {
	var b strings.Builder
	pk, err := KeyHex(c.Interface.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("PrivateKey: %w", err)
	}
	fmt.Fprintf(&b, "private_key=%s\n", pk)
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.Interface.ListenPort)
	}
	fmt.Fprintf(&b, "fwmark=%d\n", fwmark)
	for _, p := range Params {
		v := strings.TrimSpace(c.Interface.AWG[p.UAPI])
		switch p.Kind {
		case "int", "range":
			if v == "" || (p.UAPI[0] == 'h' && v == "0") {
				v = "0"
				if p.UAPI[0] == 'h' { // plain WireGuard message types
					v = string('1' + (p.UAPI[1] - '1'))
				}
			}
			v = strings.ReplaceAll(v, " ", "")
		case "bool":
			bv, _ := parseBool(v)
			v = strconv.FormatBool(bv)
		case "key":
			if v == "" {
				v = strings.Repeat("0", 64)
			} else if v, err = KeyHex(v); err != nil {
				return "", fmt.Errorf("%s: %w", p.Conf, err)
			}
		}
		fmt.Fprintf(&b, "%s=%s\n", p.UAPI, v)
	}
	return b.String(), nil
}

// PeerUAPI renders the peer part. endpoints maps peer index to a resolved ip:port.
func (c *Config) PeerUAPI(endpoints map[int]string) (string, error) {
	var b strings.Builder
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		pub, err := KeyHex(p.PublicKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.PresharedKey != "" {
			psk, err := KeyHex(p.PresharedKey)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		if ep := endpoints[i]; ep != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", ep)
		}
		ka := strings.ReplaceAll(p.PersistentKeepalive, " ", "")
		if ka == "" {
			ka = "0"
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", ka)
		b.WriteString("replace_allowed_ips=true\n")
		ips := p.AllowedIPs
		if len(ips) == 0 {
			ips = []string{"0.0.0.0/0"}
		}
		for _, a := range ips {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), nil
}

// ServerSideParams returns params that are set to non-default values and must
// match the server. For WARP these break the handshake.
func (c *Config) ServerSideParams() []string {
	var out []string
	for k, v := range c.Interface.AWG {
		p, ok := LookupParam(k)
		if !ok || !p.ServerSide {
			continue
		}
		if isNeutral(p, v) {
			continue
		}
		out = append(out, p.Conf)
	}
	sort.Strings(out)
	return out
}

func isNeutral(p Param, v string) bool {
	v = strings.TrimSpace(v)
	switch {
	case v == "" || v == "0":
		return true
	case p.Kind == "bool":
		b, _ := parseBool(v)
		return !b
	case p.UAPI == "h1":
		return v == "1"
	case p.UAPI == "h2":
		return v == "2"
	case p.UAPI == "h3":
		return v == "3"
	case p.UAPI == "h4":
		return v == "4"
	}
	return false
}

// DropServerSide removes non-neutral server-side params (used for WARP).
func (c *Config) DropServerSide() []string {
	dropped := c.ServerSideParams()
	for _, name := range dropped {
		p, _ := LookupParam(name)
		delete(c.Interface.AWG, p.UAPI)
	}
	return dropped
}

// Version guesses the AWG protocol generation from the params in use.
func (c *Config) Version() string {
	ver := "WG"
	rank := map[string]int{"WG": 0, "1.0": 1, "1.5": 2, "2.0": 3, "3.0": 4, "3.1": 5}
	for k, v := range c.Interface.AWG {
		p, ok := LookupParam(k)
		if !ok || strings.TrimSpace(v) == "" || v == "0" {
			continue
		}
		pv := p.Version
		if (p.UAPI == "h1" || p.UAPI == "h2" || p.UAPI == "h3" || p.UAPI == "h4") && strings.Contains(v, "-") {
			pv = "2.0"
		}
		if rank[pv] > rank[ver] {
			ver = pv
		}
	}
	return ver
}
