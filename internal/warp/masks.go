package warp

import (
	"math/rand/v2"
	"slices"
	"strings"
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

// Domains is a pool of sites for the QUIC I1 mask; an empty one means the
// built-in pool.
type Domains []string

// DefaultMaskDomains is the built-in pool.
func DefaultMaskDomains() Domains {
	return append(append(Domains(nil), MaskDomainsCloudflare...), MaskDomainsRU...)
}

// CleanDomains tidies a list typed by the user (URLs become host names) and
// returns the entries that are not domains separately. The built-in list comes
// back as nil, so that it keeps following new versions.
func CleanDomains(list []string) (pool Domains, bad []string) {
	seen := map[string]bool{}
	for _, raw := range list {
		d := strings.ToLower(strings.TrimSpace(raw))
		d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
		d = strings.TrimSuffix(d, "/")
		if d == "" || seen[d] {
			continue
		}
		if len(d) > 253 || !strings.Contains(d, ".") || strings.ContainsAny(d, " /:") {
			bad = append(bad, strings.TrimSpace(raw))
			continue
		}
		seen[d] = true
		pool = append(pool, d)
	}
	if slices.Equal(pool, DefaultMaskDomains()) {
		pool = nil
	}
	return pool, bad
}

func (d Domains) random() string {
	if len(d) == 0 {
		d = DefaultMaskDomains()
	}
	return d[rand.IntN(len(d))]
}

// QUICSignature returns a QUIC I1 for a random site of the pool.
func (d Domains) QUICSignature() string {
	for range 3 {
		if s, err := QUICSignature(d.random()); err == nil {
			return s
		}
	}
	return SigSTUN
}
