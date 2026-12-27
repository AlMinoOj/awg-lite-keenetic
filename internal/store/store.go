// Package store persists tunnels and settings as a JSON file.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"awg-lite/internal/awgconf"
	"awg-lite/internal/warp"
)

// WarpInfo is WARP-specific tunnel state.
type WarpInfo struct {
	Account warp.Account `json:"account"`
	warp.Recipe
	Endpoint      string   `json:"endpoint"`
	GoodEndpoints []string `json:"good_endpoints,omitempty"`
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
	s.st.Settings.Normalize() // values saved by other versions
	return s, nil
}

// Update runs fn on a copy of the state under lock and saves it. If fn or the
// save fails, nothing changes.
func (s *Store) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := deepCopy(&s.st)
	if err := fn(next); err != nil {
		return err
	}
	if err := s.save(next); err != nil {
		return err
	}
	s.st = *next
	return nil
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

func deepCopy[T any](v *T) *T {
	b, _ := json.Marshal(v)
	var c T
	_ = json.Unmarshal(b, &c)
	return &c
}

func (s *Store) save(st *State) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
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
