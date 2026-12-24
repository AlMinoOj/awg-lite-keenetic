package warp

import (
	"math/rand/v2"
	"strings"
	"sync"
)

// Domains for the QUIC I1 mask. A disguise reads best when the SNI is a site
// hosted where the packets go, so the first group are sites served by
// Cloudflare (the same network as the WARP endpoints; resolved December 2026),
// the second are Russian services from mobile-internet allowlists, plus the
// SNIs seen in working community configs (4pda.to, apteka.ru, sourceforge.net,
// 7-zip.org). Sites known to be blocked in Russia are left out, and so are
// SNIs that a field test (December 2026, Keenetic in Russia, two runs on
// different endpoints each) saw cut ~5 s into the session every time:
// animego.org, auto.ru, bookmate.com, bun.sh, fiverr.com, gazeta.ru,
// glassdoor.com, ikea.com, kinopoisk.ru, kp.ru, lenta.ru, max.ru, mixcloud.com,
// namecheap.com, pochta.ru, sberbank.ru, tbank.ru, techcrunch.com, tutu.ru,
// upwork.com, userapi.com, vk.ru, yandex.ru.
var (
	MaskDomainsCloudflare = []string{
		"4pda.to", "sourceforge.net", "cloudflare.com", "speed.cloudflare.com", "cdnjs.cloudflare.com",
		"gitlab.com", "npmjs.com", "registry.npmjs.org", "unpkg.com", "nodejs.org", "codepen.io",
		"jsfiddle.net", "replit.com", "leetcode.com", "codeforces.com", "lichess.org", "chess.com",
		"medium.com", "quora.com", "fandom.com", "genius.com", "letterboxd.com", "gamespot.com",
		"nexusmods.com", "curseforge.com", "modrinth.com", "itch.io", "steamdb.info", "mediafire.com",
		"digitalocean.com", "fontawesome.com", "bootstrapcdn.com", "deepl.com", "udemy.com",
		"researchgate.net", "economist.com", "investing.com", "iherb.com", "temu.com", "vimeo.com",
		"shikimori.one", "ficbook.net", "hubspot.com",
	}
	MaskDomainsRU = []string{
		"apteka.ru", "7-zip.org", "ya.ru", "yandex.net", "yastatic.net", "dzen.ru", "vk.com", "ok.ru",
		"mail.ru", "rutube.ru", "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "2gis.ru",
		"gosuslugi.ru", "vtb.ru", "alfabank.ru", "rzd.ru", "rbc.ru", "rambler.ru",
	}
)

var (
	maskMu     sync.RWMutex
	maskCustom []string
)

// DefaultMaskDomains is the built-in pool.
func DefaultMaskDomains() []string {
	return append(append([]string(nil), MaskDomainsCloudflare...), MaskDomainsRU...)
}

// SetMaskDomains replaces the pool; an empty list restores the built-in one.
func SetMaskDomains(list []string) {
	var clean []string
	seen := map[string]bool{}
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
		d = strings.TrimSuffix(d, "/")
		if d == "" || seen[d] || len(d) > 253 || !strings.Contains(d, ".") || strings.ContainsAny(d, " /:") {
			continue
		}
		seen[d] = true
		clean = append(clean, d)
	}
	maskMu.Lock()
	maskCustom = clean
	maskMu.Unlock()
}

// MaskDomains returns the active pool.
func MaskDomains() []string {
	maskMu.RLock()
	defer maskMu.RUnlock()
	if len(maskCustom) > 0 {
		return append([]string(nil), maskCustom...)
	}
	return DefaultMaskDomains()
}

// RandomMaskDomain picks a domain from the active pool.
func RandomMaskDomain() string {
	p := MaskDomains()
	return p[rand.IntN(len(p))]
}

// RandomQUICSignature returns a QUIC I1 for a random pool domain.
func RandomQUICSignature() string {
	for range 3 {
		if s, err := QUICSignature(RandomMaskDomain()); err == nil {
			return s
		}
	}
	return SigSTUN
}

// WithFreshMask returns a copy of params whose generated I1 disguise is
// rebuilt: a QUIC mask for another random domain (so a scan tries many SNIs),
// a WebRTC mask as a new ICE session. Params without a generated disguise (or
// with a user-set I1, see overridden) are returned as is.
func WithFreshMask(params map[string]string, overridden bool) map[string]string {
	if overridden {
		return params
	}
	switch MaskKind(params["i1"]) {
	case MaskQUIC:
		return ApplyMaskMode(params, MaskQUIC)
	case MaskWebRTC:
		return ApplyMaskMode(params, MaskWebRTC)
	}
	return params
}
