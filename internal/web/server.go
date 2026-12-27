// Package web serves the minimal UI and JSON API.
package web

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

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
func Handler(m *manager.Manager) http.Handler {
	mux := http.NewServeMux()
	s := &srv{m: m}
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
	mux.HandleFunc("PATCH /api/tunnels/{id}", s.update)
	mux.HandleFunc("DELETE /api/tunnels/{id}", s.del)
	mux.HandleFunc("GET /api/tunnels/{id}/conf", s.conf)
	mux.HandleFunc("PUT /api/settings", s.settings)
	mux.HandleFunc("POST /api/jobs/{id}/cancel", s.cancelJob)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	return guard(mux)
}

// guard blocks cross-site requests: every API call must carry a custom header,
// which browsers cannot send cross-origin without a CORS preflight we never answer.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/health" && r.Header.Get("X-Awg-Lite") != "1" {
			http.Error(w, "missing X-Awg-Lite header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type srv struct{ m *manager.Manager }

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
	if err := dec.Decode(v); err != nil {
		return errors.New("неверный JSON: " + err.Error())
	}
	return nil
}

type paramView struct {
	Conf       string `json:"conf"`
	UAPI       string `json:"uapi"`
	Kind       string `json:"kind"`
	ServerSide bool   `json:"server_side"`
	Version    string `json:"version"`
}

func (s *srv) state(w http.ResponseWriter, r *http.Request) {
	var params []paramView
	for _, p := range awgconf.Params {
		params = append(params, paramView{p.Conf, p.UAPI, p.Kind, p.ServerSide, p.Version})
	}
	writeJSON(w, 200, map[string]any{
		"version":      Version,
		"tunnels":      s.m.Views(),
		"events":       s.m.Events(),
		"jobs":         s.m.Jobs(),
		"settings":     s.m.Store().Settings(),
		"log":          logInfo(),
		"keenetic":     s.m.KeeneticInfo(),
		"profiles":     warp.Profiles(),
		"params":       params,
		"signatures":   map[string]string{"QUIC": warp.RandomQUICSignature(), "WebRTC": warp.WebRTCSignatures(1)[0], "DNS": warp.SigDNS, "STUN": warp.SigSTUN, "SIP": warp.SigSIP},
		"mask_default": warp.DefaultMaskDomains(),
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
		Overrides     map[string]string
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, err, nil)
		return
	}
	id, err := s.m.CreateWarp(strings.TrimSpace(req.Name), req.Profile, req.MaskMode, req.Overrides)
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
	var ns store.Settings
	if err := readJSON(r, &ns); err != nil {
		fail(w, err, nil)
		return
	}
	ns.ProbeTarget = strings.TrimSpace(ns.ProbeTarget)
	if err := store.CheckProbeTarget(ns.ProbeTarget); err != nil {
		fail(w, err, nil)
		return
	}
	ns.Normalize()
	old := s.m.Store().Settings()
	if err := s.m.Store().Update(func(st *store.State) error { st.Settings = ns; return nil }); err != nil {
		fail(w, err, nil)
		return
	}
	var warns []string
	if old.Listen != ns.Listen {
		warns = append(warns, "адрес веб-интерфейса изменится после перезапуска сервиса")
	}
	if old.Fwmark != ns.Fwmark {
		warns = append(warns, "fwmark применится после перезапуска туннелей")
	}
	if old.KeeneticOff != ns.KeeneticOff {
		warns = append(warns, "регистрация туннелей в Keenetic изменится после перезапуска сервиса")
	}
	s.m.ApplyLogSettings(ns)
	writeJSON(w, 200, map[string]any{"ok": true, "warnings": warns})
}

func (s *srv) cancelJob(w http.ResponseWriter, r *http.Request) {
	s.m.CancelJob(r.PathValue("id"))
	writeJSON(w, 200, map[string]any{"ok": true})
}
