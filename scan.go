package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"awg-lite/internal/manager"
	"awg-lite/internal/store"
)

// runScan answers "does WARP work from this router at all": it makes the same
// search as the WARP button, with the settings of dir, and prints how it goes.
// It registers a temporary account and does not touch the tunnels.
func runScan(dir, profile string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "настройки:", err)
		return 1
	}
	began := time.Now()
	f, err := manager.Diagnose(ctx, st.Settings(), profile, func(s string) { fmt.Println(s) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		return 1
	}
	fmt.Printf("\nработает: %s, найдено за %.0f с\n", f, time.Since(began).Seconds())
	return 0
}
