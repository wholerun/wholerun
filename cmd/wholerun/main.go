// Command wholerun serves a local gateway with durable run state.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wholerun.dev/internal/audit"
	"wholerun.dev/internal/gateway"
	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/state"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) (code int) {
	if len(args) > 0 && args[0] == "audit" {
		return verifyCommand(args[1:], os.Stdout, os.Stderr)
	}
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
	defer func() {
		if err := store.Close(); err != nil {
			log.Error("state close failed")
			code = 1
		}
	}()
	auditLog, err := audit.Open(cfg.State)
	if err != nil {
		log.Error("audit open failed", "error", err)
		return 1
	}
	defer func() {
		if err := auditLog.Close(); err != nil {
			log.Error("audit close failed")
			code = 1
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler, err := gateway.New(ctx, cfg, store, auditLog, key, log)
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

func verifyCommand(args []string, out, diagnostics io.Writer) int {
	usage := func() int {
		fmt.Fprintln(diagnostics, "usage: wholerun audit verify [-expect seq:hash] <state directory>")
		return 2
	}
	if len(args) == 0 || args[0] != "verify" {
		return usage()
	}
	flags := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	checkpoint := flags.String("expect", "", "previously retained seq:hash")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 1 || flags.NFlag() > 0 && *checkpoint == "" {
		return usage()
	}
	var expect *audit.Point
	if *checkpoint != "" {
		seq, hash, ok := strings.Cut(*checkpoint, ":")
		n, err := strconv.ParseUint(seq, 10, 64)
		if !ok || err != nil || n == 0 || len(hash) != 64 || strings.ContainsFunc(hash, func(c rune) bool {
			return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
		}) {
			return usage()
		}
		expect = &audit.Point{Seq: n, Hash: hash}
	}
	report, err := audit.Verify(flags.Arg(0), expect)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	fmt.Fprintf(out, "files: %d\nrecords: %d\nfirst seq: %d\nlast seq: %d\nlast hash: %d:%s\n", report.Files, report.Records, report.FirstSeq, report.LastSeq, report.LastSeq, report.LastHash)
	if report.EarlierMissing {
		fmt.Fprintln(out, "Earlier audit files are missing.")
	}
	if report.Unfinished {
		fmt.Fprintln(out, "The last audit record is unfinished.")
	}
	return 0
}
