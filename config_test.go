package main

import (
	"testing"
	"time"
)

func TestConfigDefaults(t *testing.T) {
	cfg, err := parseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "127.0.0.1:2222" {
		t.Errorf("default listen address = %q; it must stay on localhost", cfg.ListenAddr)
	}
}

func TestConfigEnvAndFlags(t *testing.T) {
	t.Setenv("HONEYPOT_MAX_CONNS_PER_IP", "9")
	t.Setenv("HONEYPOT_TIMEOUT", "5s")

	cfg, err := parseConfig([]string{"-timeout", "7s"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConnsPerIP != 9 {
		t.Errorf("MaxConnsPerIP = %d, want 9 from env", cfg.MaxConnsPerIP)
	}
	if cfg.HandshakeTimeout != 7*time.Second {
		t.Errorf("HandshakeTimeout = %v, want 7s (flag beats env)", cfg.HandshakeTimeout)
	}
}

func TestConfigRejectsInvalidValues(t *testing.T) {
	tests := map[string][]string{
		"bad banner":       {"-banner", "OpenSSH"},
		"zero timeout":     {"-timeout", "0s"},
		"zero conns":       {"-max-conns", "0"},
		"zero conns by ip": {"-max-conns-per-ip", "0"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parseConfig(args); err == nil {
				t.Errorf("parseConfig(%v) = nil error, want an error", args)
			}
		})
	}
}

func TestConfigRejectsBadEnv(t *testing.T) {
	t.Setenv("HONEYPOT_MAX_CONNS", "lots")
	if _, err := parseConfig(nil); err == nil {
		t.Error("expected an error for a non-numeric HONEYPOT_MAX_CONNS")
	}
}
