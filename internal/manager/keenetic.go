package manager

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/keenetic"
	"awg-lite/internal/store"
)

// WARP's own resolvers, bound to a WARP tunnel's interface by default.
var warpDNS = []string{"1.1.1.1", "1.0.0.1"}

// KeeneticInfo describes the firmware integration for the panel.
func (m *Manager) KeeneticInfo() map[string]any {
	return map[string]any{"available": m.kn.Available(), "enabled": m.kn.Enabled()}
}

// recordOf is what the firmware should know about a tunnel.
func recordOf(t *store.Tunnel, cfg *awgconf.Config) keenetic.Tunnel {
	return keenetic.Tunnel{Iface: t.Iface, Name: t.Name, MTU: mtuOf(cfg), DNS: dnsOf(t, cfg), Addrs: addrsOf(cfg)}
}

// dnsOf returns the name servers bound to a tunnel's firmware interface: the
// tunnel's own list, or else the default.
func dnsOf(t *store.Tunnel, cfg *awgconf.Config) []string {
	if len(t.DNS) > 0 {
		return slices.Clone(t.DNS)
	}
	return defaultDNS(t, cfg)
}

// defaultDNS is WARP's resolvers or the IPv4 ones from the config.
func defaultDNS(t *store.Tunnel, cfg *awgconf.Config) []string {
	if t.Kind == "warp" {
		return slices.Clone(warpDNS)
	}
	var out []string
	for _, d := range cfg.Interface.DNS {
		if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil && a.Is4() {
			out = append(out, a.String())
		}
	}
	return out
}

// ParseDNS parses a comma/space separated list of IPv4 resolvers.
func ParseDNS(s string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' }) {
		a, err := netip.ParseAddr(f)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("DNS: %q — не IPv4-адрес", f)
		}
		if !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	return out, nil
}

// Migrate moves tunnels with automatic awgN names to devices provided by the
// firmware. It has to be done before anything else touches them.
func (m *Manager) Migrate() {
	for _, t := range m.st.Tunnels() {
		if !m.kn.Wants(t.Iface) {
			continue
		}
		old := t.Iface
		dev, err := m.kn.Allocate(m.ctx, m.usedIfaces())
		if err != nil {
			m.logf(t.Name, "warn", "Keenetic: %s остаётся без регистрации: %v", old, err)
			continue
		}
		t.Iface = dev
		if err := m.st.PutTunnel(t); err != nil {
			m.logf(t.Name, "error", "сохранение: %v", err)
			continue
		}
		m.logf(t.Name, "info", "интерфейс %s → %s (в Keenetic: %s)", old, dev, m.kn.Record(dev))
	}
}
