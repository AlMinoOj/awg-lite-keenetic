// Package web serves the minimal UI and JSON API.
package web

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"awg-lite/internal/access"
	"awg-lite/internal/awgconf"
	"awg-lite/internal/logfile"
	"awg-lite/internal/manager"
	"awg-lite/internal/store"
	"awg-lite/internal/warp"
)

//go:embed index.html
var indexHTML []byte

// Version is set by main.
var Version = "dev"

// Handler builds the HTTP handler.
func Handler(m *manager.Manager, a *access.Access) http.Handler {
	mux := http.NewServeMux()
	s := &srv{m: m, access: a}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("POST /api/import", s.importConf)
	mux.HandleFunc("POST /api/warp", s.createWarp)
	mux.HandleFunc("POST /api/tunnels/{id}/enable", s.enable)
	mux.HandleFunc("POST /api/tunnels/{id}/heal", s.heal)
	mux.HandleFunc("POST /api/tunnels/{id}/restart", s.restart)
	mux.HandleFunc("POST /api/tunnels/{id}/ip", s.exitIP)
	mux.HandleFunc("POST /api/tunnels/{id}/speed", s.speed)
	mux.HandleFunc("PATCH /api/tunnels/{id}", s.update)
	mux.HandleFunc("DELETE /api/tunnels/{id}", s.del)
	mux.HandleFunc("GET /api/tunnels/{id}/conf", s.conf)
	mux.HandleFunc("PUT /api/settings", s.settings)
	mux.HandleFunc("POST /api/jobs/{id}/cancel", s.cancelJob)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	return a.Guard(mux)
}

type srv struct {
	m      *manager.Manager
	access *access.Access
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error, warns []string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "warnings": warns})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	err := dec.Decode(v)
	var wrong *json.UnmarshalTypeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &wrong) && strings.HasPrefix(wrong.Value, "number"):
		return fmt.Errorf("%s: нужно целое число", store.NumberName(wrong.Field))
	}
	return errors.New("неверный JSON: " + err.Error())
}

type paramView struct {
	Conf       string `json:"conf"`
	UAPI       string `json:"uapi"`
	ServerSide bool   `json:"server_side"`
	Version    string `json:"version"`
}

func (s *srv) state(w http.ResponseWriter, r *http.Request) {
	var params []paramView
	for _, p := range awgconf.Params {
		params = append(params, paramView{p.Conf, p.UAPI, p.ServerSide, p.Version})
	}
	set := s.m.Store().Settings()
	writeJSON(w, 200, map[string]any{
		"version":      Version,
		"tunnels":      s.m.Views(),
		"events":       s.m.Events(),
		"jobs":         s.m.Jobs(),
		"settings":     set,
		"log":          logInfo(),
		"keenetic":     s.m.KeeneticInfo(),
		"profiles":     warp.Profiles(),
		"params":       params,
		"signatures":   warp.Templates(set.MaskDomains),
		"mask_default": warp.DefaultMaskDomains(),
		// rules the panel follows but does not know by itself
		"limits":          store.Limits(),
		"masks":           warp.Masks(),
		"default_profile": warp.DefaultProfile,
	})
}

func (s *srv) importConf(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Text string }
	if err := readJSON(r, &req); err != nil {
		fail(w, err, nil)
		return
	}
	t, warns, err := s.m.Import(strings.TrimSpace(req.Name), req.Text)
	if err != nil && t == nil {
		fail(w, err, warns)
		return
	}
	resp := map[string]any{"id": t.ID, "warnings": warns}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, 200, resp)
}

func (s *srv) createWarp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Profile string
		MaskMode      string `json:"mask_mode"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, err, nil)
		return
	}
	id, err := s.m.CreateWarp(strings.TrimSpace(req.Name), req.Profile, req.MaskMode)
	if err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"job": id})
}

func (s *srv) enable(w http.ResponseWriter, r *http.Request) {
	var req struct{ On bool }
	if err := readJSON(r, &req); err != nil {
		fail(w, err, nil)
		return
	}
	if err := s.m.SetEnabled(r.PathValue("id"), req.On); err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *srv) heal(w http.ResponseWriter, r *http.Request) {
	if err := s.m.Heal(r.PathValue("id")); err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *srv) restart(w http.ResponseWriter, r *http.Request) {
	if err := s.m.Restart(r.PathValue("id")); err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *srv) exitIP(w http.ResponseWriter, r *http.Request) {
	ip, err := s.m.ExitIP(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ip": ip})
}

func (s *srv) speed(w http.ResponseWriter, r *http.Request) {
	var req struct{ Up bool }
	if err := readJSON(r, &req); err != nil {
		fail(w, err, nil)
		return
	}
	mbps, err := s.m.Speed(r.Context(), r.PathValue("id"), req.Up)
	if err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"mbps": mbps})
}

func (s *srv) update(w http.ResponseWriter, r *http.Request) {
	var p manager.TunnelPatch
	if err := readJSON(r, &p); err != nil {
		fail(w, err, nil)
		return
	}
	warns, err := s.m.Update(r.PathValue("id"), p)
	if err != nil {
		fail(w, err, warns)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warnings": warns})
}

func (s *srv) del(w http.ResponseWriter, r *http.Request) {
	if err := s.m.Delete(r.PathValue("id")); err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *srv) conf(w http.ResponseWriter, r *http.Request) {
	text, err := s.m.ExportConf(r.PathValue("id"))
	if err != nil {
		fail(w, err, nil)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, text)
}

func logInfo() map[string]any {
	path, used := logfile.Info()
	return map[string]any{"path": path, "bytes": used}
}

func (s *srv) settings(w http.ResponseWriter, r *http.Request) {
	ns := store.Defaults() // for fields that are missing or null
	if err := readJSON(r, &ns); err != nil {
		fail(w, err, nil)
		return
	}
	next := cmp.Or(ns.Listen, store.Defaults().Listen)
	if store.CheckListen(next) == nil && next != s.m.Store().Settings().Listen {
		if err := s.access.Check(next); err != nil {
			fail(w, err, nil)
			return
		}
	}
	warns, err := s.m.ChangeSettings(ns)
	if err != nil {
		fail(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warnings": warns})
}

func (s *srv) cancelJob(w http.ResponseWriter, r *http.Request) {
	s.m.CancelJob(r.PathValue("id"))
	writeJSON(w, 200, map[string]any{"ok": true})
}
