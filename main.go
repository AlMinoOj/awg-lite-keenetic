// awg-lite — minimal AmneziaWG + WARP tunnel manager for Keenetic/Entware.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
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
	scan := flag.Bool("scan", false, "проверить, работает ли WARP с этого роутера, и выйти (туннели не затрагиваются)")
	scanProfile := flag.String("profile", "", "с какого профиля начать -scan")
	logPath := flag.String("log", "", "файл лога с ротацией по размеру (по умолчанию stdout)")
	flag.Parse()
	engine.ManageMemory()
	if *showVer {
		fmt.Println("awg-lite", version)
		return
	}
	if *scan {
		os.Exit(runScan(*dir, *scanProfile))
	}
	engine.Verbose = *verbose
	web.Version = version
	log.SetFlags(log.LstdFlags)

	_ = os.MkdirAll(*dir, 0o700)
	lock, busy := lockDir(filepath.Join(*dir, "lock"))
	if busy {
		log.Fatalf("awg-lite уже запущен с каталогом %s", *dir)
	}
	defer runtime.KeepAlive(lock)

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
	m.Migrate() // before the panel lets anyone edit the tunnels
	m.Note("info", "awg-lite "+version)
	srv := &http.Server{Handler: web.Handler(m), ReadHeaderTimeout: 10 * time.Second}
	p := panel{addr: addr, fallback: store.Defaults().Listen, retry: 5 * time.Second, patience: time.Minute, note: m.Note, opened: m.PanelOpened}
	go p.serve(ctx, srv)
	// after the panel: without DNS a start can take a long time
	go m.StartAll()

	<-ctx.Done()
	log.Print("остановка…")
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	m.StopAll()
	os.Exit(0)
}
