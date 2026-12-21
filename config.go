package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings. Every setting can be given as a
// command-line flag or as an environment variable (flags win), so the same
// binary works locally and in a container.
type Config struct {
	ListenAddr       string
	HostKeyPath      string
	ServerVersion    string
	LogFile          string
	HandshakeTimeout time.Duration
	MaxConns         int
	MaxConnsPerIP    int
}

func parseConfig(args []string) (Config, error) {
	var c Config
	fs := flag.NewFlagSet("honeypot", flag.ContinueOnError)

	fs.StringVar(&c.ListenAddr, "listen", envString("HONEYPOT_LISTEN", "127.0.0.1:2222"),
		"address to listen on (env HONEYPOT_LISTEN)")
	fs.StringVar(&c.HostKeyPath, "hostkey", envString("HONEYPOT_HOSTKEY", "host_ed25519"),
		"path to the host private key, created if missing (env HONEYPOT_HOSTKEY)")
	fs.StringVar(&c.ServerVersion, "banner", envString("HONEYPOT_BANNER", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"),
		"SSH version banner sent to clients (env HONEYPOT_BANNER)")
	fs.StringVar(&c.LogFile, "log-file", envString("HONEYPOT_LOG_FILE", ""),
		"also write logs to this file, rotated automatically; empty means stdout only (env HONEYPOT_LOG_FILE)")

	timeout, err := envDuration("HONEYPOT_TIMEOUT", 30*time.Second)
	if err != nil {
		return c, err
	}
	fs.DurationVar(&c.HandshakeTimeout, "timeout", timeout,
		"time a client has to finish the handshake and login (env HONEYPOT_TIMEOUT)")

	maxConns, err := envInt("HONEYPOT_MAX_CONNS", 200)
	if err != nil {
		return c, err
	}
	fs.IntVar(&c.MaxConns, "max-conns", maxConns,
		"maximum concurrent connections in total (env HONEYPOT_MAX_CONNS)")

	maxPerIP, err := envInt("HONEYPOT_MAX_CONNS_PER_IP", 5)
	if err != nil {
		return c, err
	}
	fs.IntVar(&c.MaxConnsPerIP, "max-conns-per-ip", maxPerIP,
		"maximum concurrent connections from one IP (env HONEYPOT_MAX_CONNS_PER_IP)")

	if err := fs.Parse(args); err != nil {
		return c, err
	}
	return c, c.validate()
}

func (c Config) validate() error {
	var errs []error
	if !strings.HasPrefix(c.ServerVersion, "SSH-2.0-") {
		errs = append(errs, errors.New("banner must start with SSH-2.0-"))
	}
	if c.HandshakeTimeout <= 0 {
		errs = append(errs, errors.New("timeout must be positive"))
	}
	if c.MaxConns < 1 {
		errs = append(errs, errors.New("max-conns must be at least 1"))
	}
	if c.MaxConnsPerIP < 1 {
		errs = append(errs, errors.New("max-conns-per-ip must be at least 1"))
	}
	return errors.Join(errs...)
}

func envString(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envInt(key string, def int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}
