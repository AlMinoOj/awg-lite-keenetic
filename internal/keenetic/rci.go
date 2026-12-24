// Package keenetic registers awg-lite tunnels in the Keenetic firmware (NDM)
// as OpkgTun interfaces through its local RCI API. The firmware then knows
// the tunnel's name (description), address and DNS servers: they show up in
// its web UI and policies, and in tools that read them from RCI (firc).
//
// An OpkgTun<N> record makes the firmware create a persistent TUN device
// opkgtun<N>; awg-lite attaches to it instead of creating its own.
package keenetic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// DefaultBase is the RCI endpoint on the router itself.
const DefaultBase = "http://127.0.0.1:79/rci/"

// MaxIndex bounds OpkgTun numbers (the firmware accepts OpkgTun0..16).
const MaxIndex = 16

// Client talks to RCI.
type Client struct {
	Base string
	HC   *http.Client
}

// New returns a client for the local RCI.
func New() *Client {
	return &Client{Base: DefaultBase, HC: &http.Client{Timeout: 30 * time.Second}}
}

// DevName is the Linux device of OpkgTun<n>.
func DevName(n int) string { return fmt.Sprintf("opkgtun%d", n) }

// RecName is the firmware interface name of OpkgTun<n>.
func RecName(n int) string { return fmt.Sprintf("OpkgTun%d", n) }

// DevIndex parses "opkgtun<n>".
func DevIndex(dev string) (int, bool) {
	s, ok := strings.CutPrefix(dev, "opkgtun")
	if !ok || s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > MaxIndex {
		return 0, false
	}
	return n, true
}

// RecOf maps a device name to its firmware record ("" if not an OpkgTun).
func RecOf(dev string) string {
	if n, ok := DevIndex(dev); ok {
		return RecName(n)
	}
	return ""
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.HC.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("RCI %s: HTTP %d", path, resp.StatusCode)
	}
	return json.Unmarshal(body, v)
}

// post sends commands; an error names the first refused one.
func (c *Client) post(ctx context.Context, cmds ...any) error {
	b, err := json.Marshal(cmds)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HC.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("RCI: HTTP %d", resp.StatusCode)
	}
	var ans any
	if err := json.Unmarshal(body, &ans); err != nil {
		return fmt.Errorf("RCI: %w", err)
	}
	if msg := firstError(ans); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// firstError finds {"status":[{"status":"error","message":...}]} anywhere.
func firstError(v any) string {
	switch x := v.(type) {
	case map[string]any:
		if st, ok := x["status"].([]any); ok {
			for _, s := range st {
				if m, ok := s.(map[string]any); ok && m["status"] == "error" {
					if msg, _ := m["message"].(string); msg != "" {
						return msg
					}
					return "ошибка RCI"
				}
			}
		}
		for _, e := range x {
			if msg := firstError(e); msg != "" {
				return msg
			}
		}
	case []any:
		for _, e := range x {
			if msg := firstError(e); msg != "" {
				return msg
			}
		}
	}
	return ""
}

// Available reports whether RCI answers (i.e. this is a Keenetic router).
func (c *Client) Available(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var v map[string]any
	return c.get(ctx, "show/version", &v) == nil && v["release"] != nil
}

// Record is an interface as stored in the running config.
type Record struct {
	Description string
	Public      bool
	Address     string
	Mask        string
	MTU         int
	Up          bool
}

type rcIface struct {
	Description   string `json:"description"`
	SecurityLevel struct {
		Public bool `json:"public"`
	} `json:"security-level"`
	IP struct {
		Address struct {
			Address string `json:"address"`
			Mask    string `json:"mask"`
		} `json:"address"`
		MTU json.RawMessage `json:"mtu"`
	} `json:"ip"`
	Up bool `json:"up"`
}

// Records returns the running-config interfaces by name.
func (c *Client) Records(ctx context.Context) (map[string]Record, error) {
	var raw map[string]json.RawMessage
	if err := c.get(ctx, "show/rc/interface", &raw); err != nil {
		return nil, err
	}
	if _, bad := raw["status"]; bad {
		return nil, errors.New("RCI: список интерфейсов не прочитан")
	}
	out := make(map[string]Record, len(raw))
	for name, b := range raw {
		var r rcIface
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		mtu, _ := strconv.Atoi(strings.Trim(string(r.IP.MTU), `"`))
		out[name] = Record{Description: r.Description, Public: r.SecurityLevel.Public,
			Address: r.IP.Address.Address, Mask: r.IP.Address.Mask, MTU: mtu, Up: r.Up}
	}
	return out, nil
}

// NameServer is an "ip name-server" line.
type NameServer struct {
	Address   string `json:"address"`
	Domain    string `json:"domain"`
	Interface string `json:"interface"`
}

// NameServers returns the configured name servers.
func (c *Client) NameServers(ctx context.Context) ([]NameServer, error) {
	var ns []NameServer
	return ns, c.get(ctx, "show/rc/ip/name-server", &ns)
}

func iface(name string, kv ...any) map[string]any {
	m := map[string]any{"name": name}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return map[string]any{"interface": m}
}

// Want is the desired state of one OpkgTun record.
type Want struct {
	Name string       // OpkgTun<N>
	Desc string       // shown as the interface name
	Addr netip.Prefix // IPv4 address in the firmware config; zero = none
	MTU  int
	Up   bool
	DNS  []string // IPv4 name servers bound to the interface
}

func maskOf(bits int) string {
	m := net.CIDRMask(bits, 32)
	return net.IP(m).String()
}

// Ensure creates the record if needed and brings it to w. changed is true
// when the configuration (not just up/down) was modified and needs a save.
// A record that exists with another owner's mark ("firc:...") is refused.
func (c *Client) Ensure(ctx context.Context, w Want, recs map[string]Record) (changed bool, err error) {
	if recs == nil {
		if recs, err = c.Records(ctx); err != nil {
			return false, err
		}
	}
	cur, exists := recs[w.Name]
	if exists && strings.HasPrefix(cur.Description, "firc:") {
		return false, fmt.Errorf("%s занят firc (%q)", w.Name, cur.Description)
	}
	desc := w.Desc
	if len(desc) > 64 {
		desc = desc[:64]
	}
	if !exists {
		if err := c.post(ctx, iface(w.Name, "description", desc)); err != nil {
			return false, fmt.Errorf("создание %s: %w", w.Name, err)
		}
		cur, changed = Record{Description: desc}, true
	}
	var errs []error
	// The address goes first and on its own, so a refusal doesn't block the
	// rest. No address (the usual case) clears a configured one.
	want := w.Addr
	if want.IsValid() {
		a, m := want.Addr().String(), maskOf(want.Bits())
		if cur.Address != a || cur.Mask != m {
			changed = true
			if err := c.post(ctx, iface(w.Name, "ip", map[string]any{"address": map[string]any{"address": a, "mask": m}})); err != nil {
				errs = append(errs, fmt.Errorf("адрес %s: %w", w.Name, err))
			}
		}
	} else if cur.Address != "" {
		changed = true
		if err := c.post(ctx, iface(w.Name, "ip", map[string]any{"address": map[string]any{"no": true}})); err != nil {
			errs = append(errs, fmt.Errorf("адрес %s: %w", w.Name, err))
		}
	}
	var cmds []any
	if cur.Description != desc {
		cmds = append(cmds, iface(w.Name, "description", desc))
	}
	if !cur.Public {
		cmds = append(cmds, iface(w.Name, "security-level", map[string]any{"public": true}))
	}
	if w.MTU > 0 && cur.MTU != w.MTU {
		cmds = append(cmds, iface(w.Name, "ip", map[string]any{"mtu": w.MTU}))
	}
	if len(cmds) > 0 {
		changed = true
	}
	if cur.Up != w.Up || !exists {
		cmds = append(cmds, iface(w.Name, "up", w.Up))
	}
	if len(cmds) > 0 {
		if err := c.post(ctx, cmds...); err != nil {
			errs = append(errs, fmt.Errorf("настройка %s: %w", w.Name, err))
		}
	}
	nsChanged, err := c.syncNameServers(ctx, w.Name, w.DNS)
	if err != nil {
		errs = append(errs, err)
	}
	return changed || nsChanged, errors.Join(errs...)
}

func (c *Client) syncNameServers(ctx context.Context, name string, want []string) (bool, error) {
	all, err := c.NameServers(ctx)
	if err != nil {
		return false, err
	}
	keep := map[string]bool{}
	for _, a := range want {
		keep[a] = true
	}
	have := map[string]bool{}
	var cmds []any
	for _, ns := range all {
		if ns.Interface != name {
			continue
		}
		if keep[ns.Address] && ns.Domain == "" {
			have[ns.Address] = true
			continue
		}
		cmds = append(cmds, map[string]any{"ip": map[string]any{"name-server": map[string]any{
			"no": true, "address": ns.Address, "domain": ns.Domain, "interface": name}}})
	}
	for _, a := range want {
		if !have[a] {
			have[a] = true
			cmds = append(cmds, map[string]any{"ip": map[string]any{"name-server": map[string]any{
				"address": a, "interface": name}}})
		}
	}
	if len(cmds) == 0 {
		return false, nil
	}
	if err := c.post(ctx, cmds...); err != nil {
		return true, fmt.Errorf("DNS для %s: %w", name, err)
	}
	return true, nil
}

// SetUp switches the record up or down (not saved: a start sets it again).
func (c *Client) SetUp(ctx context.Context, name string, up bool) error {
	return c.post(ctx, iface(name, "up", up))
}

// Remove deletes the record with its name servers; the firmware removes the
// device, and a device left behind is un-persisted.
func (c *Client) Remove(ctx context.Context, name, dev string) error {
	if _, err := c.syncNameServers(ctx, name, nil); err != nil {
		return err
	}
	if err := c.post(ctx, iface(name, "no", true)); err != nil {
		return fmt.Errorf("удаление %s: %w", name, err)
	}
	for i := 0; i < 10; i++ {
		if _, err := net.InterfaceByName(dev); err != nil {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return unpersist(dev)
}

// Save writes the running config to flash.
func (c *Client) Save(ctx context.Context) error {
	return c.post(ctx, map[string]any{"system": map[string]any{"configuration": map[string]any{"save": map[string]any{}}}})
}

// WaitDevice waits until the firmware has created dev.
func WaitDevice(ctx context.Context, dev string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := net.InterfaceByName(dev); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("прошивка не создала устройство %s", dev)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// FreeIndex picks the lowest OpkgTun number that has no record, no device
// and is not in used.
func FreeIndex(recs map[string]Record, used map[int]bool) (int, error) {
	for n := 0; n <= MaxIndex; n++ {
		if used[n] {
			continue
		}
		if _, ok := recs[RecName(n)]; ok {
			continue
		}
		if _, err := net.InterfaceByName(DevName(n)); err == nil {
			continue
		}
		return n, nil
	}
	return 0, errors.New("нет свободного номера OpkgTun (0–16)")
}
