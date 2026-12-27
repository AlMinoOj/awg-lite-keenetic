package warp

import (
	"fmt"
	"math/rand/v2"
	"sort"
)

// WARP is a plain WireGuard server, so only client-side AmneziaWG params can
// be used: junk packets (Jc/Jmin/Jmax), signature packets (I1-I5), content
// padding and timings (3.x). S1-S4, H1-H4, header protection and random
// trailers stay neutral.

// Signature packet templates for I1-I5.
const (
	// DNS A query for www.google.com.
	SigDNS = "<r 2><b 0x01000001000000000000><b 0x0377777706676f6f676c6503636f6d0000010001>"
	// STUN Binding Request.
	SigSTUN = "<b 0x000100002112a442><r 12>"
	// SIP-like OPTIONS (ASCII).
	SigSIP = "<b 0x4f5054494f4e53207369703a><rc 8><b 0x2e636f6d205349502f322e300d0a5669613a205349502f322e302f554450200d0a0d0a>"
)

// Profile is a named WARP-compatible obfuscation preset.
type Profile struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Desc      string `json:"desc"`
	Keepalive string `json:"keepalive"`
	// Legacy profiles still work for tunnels that use them, but are not
	// offered in the UI, rotation or new tunnels.
	Legacy bool `json:"-"`
	gen    func(r *rand.Rand, d Domains) map[string]string
}

// Params generates the AWG params (UAPI keys) for this profile; d are the sites
// its QUIC disguise may imitate.
func (p Profile) Params(d Domains) map[string]string {
	r := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	if p.gen == nil {
		return map[string]string{}
	}
	return p.gen(r, d)
}

func junk(r *rand.Rand, jc0, jc1, min0, min1, spread0, spread1 int) map[string]string {
	jc := jc0 + r.IntN(jc1-jc0+1)
	jmin := min0 + r.IntN(min1-min0+1)
	jmax := jmin + spread0 + r.IntN(spread1-spread0+1)
	return map[string]string{
		"jc":   fmt.Sprint(jc),
		"jmin": fmt.Sprint(jmin),
		"jmax": fmt.Sprint(jmax),
	}
}

func with(m map[string]string, kv ...string) map[string]string {
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

var profiles = []Profile{
	{Name: "wg", Version: "WG", Desc: "чистый WireGuard без обфускации", Keepalive: "25", Legacy: true},
	{Name: "awg1.0", Version: "1.0", Desc: "только junk-пакеты", Keepalive: "25", Legacy: true,
		gen: func(r *rand.Rand, _ Domains) map[string]string { return junk(r, 3, 6, 40, 60, 10, 50) }},
	{Name: "awg1.5-quic", Version: "1.5", Desc: "junk + I1: настоящий QUIC Initial с SNI популярного сайта", Keepalive: "25", Legacy: true,
		gen: func(r *rand.Rand, d Domains) map[string]string {
			return with(junk(r, 3, 6, 40, 60, 10, 50), "i1", d.QUICSignature())
		}},
	{Name: "awg1.5-dns", Version: "1.5", Desc: "junk + I1 под DNS-запрос", Keepalive: "25", Legacy: true,
		gen: func(r *rand.Rand, _ Domains) map[string]string {
			return with(junk(r, 3, 6, 40, 60, 10, 50), "i1", SigDNS)
		}},
	{Name: "awg1.5-stun", Version: "1.5", Desc: "junk + I1 под STUN", Keepalive: "25", Legacy: true,
		gen: func(r *rand.Rand, _ Domains) map[string]string {
			return with(junk(r, 3, 6, 40, 60, 10, 50), "i1", SigSTUN)
		}},
	{Name: "awg2.0", Version: "2.0", Desc: "случайные junk + цепочка I1-I3 (QUIC с SNI, DNS, STUN)", Keepalive: "25", Legacy: true,
		gen: func(r *rand.Rand, d Domains) map[string]string {
			return with(junk(r, 2, 8, 32, 80, 16, 128), "i1", d.QUICSignature(), "i2", SigDNS, "i3", SigSTUN)
		}},
	{Name: "awg3.0", Version: "3.0", Desc: "junk + I1-маска + content padding + плавающий keepalive", Keepalive: "20-30",
		gen: func(r *rand.Rand, d Domains) map[string]string {
			return with(junk(r, 3, 6, 40, 60, 10, 50), "i1", d.QUICSignature(), "content_padding_addition", "16-96")
		}},
	{Name: "awg3.1", Version: "3.1", Desc: "3.0 + DNS в I2 + случайные тайминги + DisableCookies", Keepalive: "20-30",
		gen: func(r *rand.Rand, d Domains) map[string]string {
			return with(junk(r, 3, 6, 40, 60, 10, 50),
				"i1", d.QUICSignature(), "i2", SigDNS,
				"content_padding_addition", "16-96",
				"rekey_after_time", "100-120",
				"rekey_timeout", "3-7",
				"reject_after_time", "150-180",
				"keepalive_timeout", "5-15",
				"max_handshake_attempts", "15-20",
				"disable_cookies", "true")
		}},
}

// DefaultProfile is used for new WARP tunnels. DPI decrypts QUIC Initial
// packets: a fake QUIC header with random bytes was cut ~5 s into the session,
// while a real Initial with an ordinary site's SNI passes like an HTTP/3 visit.
const DefaultProfile = "awg3.1"

// Profiles returns the current (non-legacy) profiles.
func Profiles() []Profile {
	var out []Profile
	for _, p := range profiles {
		if !p.Legacy {
			out = append(out, p)
		}
	}
	return out
}

// ProfileNames returns the current (non-legacy) profile names.
func ProfileNames() []string {
	var n []string
	for _, p := range Profiles() {
		n = append(n, p.Name)
	}
	return n
}

// IsLegacy reports whether name is a legacy profile.
func IsLegacy(name string) bool {
	p, ok := GetProfile(name)
	return ok && p.Legacy
}

// GetProfile finds a profile by name.
func GetProfile(name string) (Profile, bool) {
	for _, p := range profiles {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// RotationOrder returns the current profiles to try after current, preferring
// stronger obfuscation first. Legacy profiles are never rotated to.
func RotationOrder(current string, allowed []string) []string {
	pref := map[string]int{"awg3.1": 0, "awg3.0": 1}
	var out []string
	for _, n := range allowed {
		if n != current {
			if p, ok := GetProfile(n); ok && !p.Legacy {
				out = append(out, n)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return pref[out[i]] < pref[out[j]] })
	return out
}
