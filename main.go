// Command honeypot runs a fake SSH server that logs every login attempt and
// lets nobody in.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := parseConfig(os.Args[1:])
	if err != nil {
		return err
	}

	logger, closeLog := newLogger(cfg.LogFile)
	defer func() { _ = closeLog() }()
	slog.SetDefault(logger)

	hostKey, err := loadOrCreateHostKey(cfg.HostKeyPath)
	if err != nil {
		return err
	}

	// Ctrl+C or SIGTERM (sent by `docker stop`) starts a clean shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return NewServer(cfg, hostKey, logger).ListenAndServe(ctx)
}
