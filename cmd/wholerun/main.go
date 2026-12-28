// Command wholerun serves a local gateway with durable run state.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"wholerun.dev/internal/gateway"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if len(args) != 1 {
		log.Error("usage: wholerun <settings.json>")
		return 1
	}
	cfg, err := settings.Load(args[0])
	if err != nil {
		log.Error("settings failed", "error", err)
		return 1
	}
	key := os.Getenv("WHOLERUN_START_KEY")
	store, err := state.Open(cfg.State, cfg.RunLifetime)
	if err != nil {
		log.Error("state open failed", "error", err)
		return 1
	}
	defer store.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler, err := gateway.New(ctx, cfg, store, key, log)
	if err != nil {
		if ctx.Err() != nil {
			return 0
		}
		log.Error("gateway startup failed", "error", err)
		return 1
	}
	defer handler.Close()
	for name, server := range cfg.Servers {
		if server.TokenEnv == "" {
			log.Warn("server has no token; direct access must be blocked", "server", name)
		}
	}
	return serve(ctx, cfg.Listen, handler, store, log)
}

func serve(ctx context.Context, address string, handler http.Handler, store *state.Store, log *slog.Logger) int {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		log.Error("listen failed", "address", address, "error", err)
		return 1
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(slog.NewTextHandler(os.Stderr, nil), slog.LevelError),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	log.Info("listening", "address", listener.Addr().String())
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			drain, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := server.Shutdown(drain)
			cancel()
			if err != nil {
				server.Close()
			}
			<-done
			if err := store.Close(); err != nil {
				log.Error("state close failed")
			}
			return 0
		case err := <-done:
			if !errors.Is(err, http.ErrServerClosed) {
				log.Error("http server failed")
				return 1
			}
			return 0
		case <-ticker.C:
			if err := store.Sweep(); err != nil {
				log.Error("state sweep failed")
			}
		}
	}
}
