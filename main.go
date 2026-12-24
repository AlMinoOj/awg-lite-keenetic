// awg-lite — minimal AmneziaWG + WARP tunnel manager for Keenetic/Entware.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"awg-lite/internal/engine"
	"awg-lite/internal/logfile"
	"awg-lite/internal/manager"
	"awg-lite/internal/store"
	"awg-lite/internal/web"
)

var version = "dev"

func main() {
	dir := flag.String("dir", "/opt/etc/awg-lite", "каталог данных")
	listen := flag.String("listen", "", "адрес веб-интерфейса (переопределяет настройку)")
	verbose := flag.Bool("v", false, "подробный лог amneziawg-go")
	showVer := flag.Bool("version", false, "показать версию")
	scan := flag.Bool("scan", false, "диагностика: зарегистрировать временный аккаунт WARP, просканировать эндпоинты и выйти")
	scanProfile := flag.String("profile", "", "профиль для -scan (по умолчанию все по очереди)")
	scanPer := flag.Int("per", 1, "хостов на подсеть для -scan")
	probeRescan := flag.Bool("rescan", false, "для -probe: сначала найти рабочий эндпоинт сканером, затем переподключаться к нему")
	probeSus := flag.String("sustain", "", "для -probe: проверить удержание трафика, профили через запятую или all")
	probeEP := flag.String("ep", "", "эндпоинт для -probe (по умолчанию из туннеля)")
	logPath := flag.String("log", "", "файл лога с ротацией по размеру (по умолчанию stdout)")
	probe := flag.String("probe", "", "диагностика: проверить рукопожатие туннеля (имя или интерфейс) с разными TUN/bind и выйти")
	flag.Parse()
	if os.Getenv("GOMEMLIMIT") == "" {
		// soft limit: the router has ~500 MB shared with everything else
		debug.SetMemoryLimit(48 << 20)
	}
	if *showVer {
		fmt.Println("awg-lite", version)
		return
	}
	if *probe != "" {
		engine.Verbose = *verbose
		os.Exit(runProbe(*dir, *probe, *probeEP, *probeRescan, *probeSus))
	}
	if *scan {
		os.Exit(runScan(*scanProfile, *scanPer))
	}
	engine.Verbose = *verbose
	web.Version = version
	log.SetFlags(log.LstdFlags)

	st, err := store.Open(filepath.Join(*dir, "state.json"))
	if err != nil {
		log.Fatalf("состояние: %v", err)
	}
	if err := st.Update(func(*store.State) error { return nil }); err != nil {
		log.Fatalf("запись в %s: %v", *dir, err)
	}
	if *logPath != "" {
		set := st.Settings()
		lw, err := logfile.Open(*logPath, int64(set.LogMaxKB)<<10, set.LogFiles)
		if err != nil {
			log.Fatalf("лог %s: %v", *logPath, err)
		}
		defer lw.Close()
		log.SetOutput(lw)
		logfile.SetDefault(lw)
	}
	addr := st.Settings().Listen
	if *listen != "" {
		addr = *listen
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	m := manager.New(ctx, st)
	m.ApplyLogSettings(st.Settings())
	m.StartAll()

	srv := &http.Server{Addr: addr, Handler: web.Handler(m), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("awg-lite %s: веб-интерфейс на %s", version, addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("веб-сервер: %v", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Print("остановка…")
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	m.StopAll()
	os.Exit(0)
}
