package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"awg-lite/internal/manager"
	"awg-lite/internal/store"
)

func TestSettingsRejectIPv6Target(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(manager.New(context.Background(), st))
	put := func(target string) int {
		s := st.Settings()
		s.ProbeTarget = target
		b, _ := json.Marshal(s)
		r := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(b)))
		r.Header.Set("X-Awg-Lite", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := put("2606:4700:4700::1111"); c != http.StatusBadRequest || st.Settings().ProbeTarget != store.Defaults().ProbeTarget {
		t.Fatalf("code %d, target %q", c, st.Settings().ProbeTarget)
	}
	if c := put(" ya.ru "); c != http.StatusOK || st.Settings().ProbeTarget != "ya.ru" {
		t.Fatalf("code %d, target %q", c, st.Settings().ProbeTarget)
	}
}
