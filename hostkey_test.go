package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestHostKeyIsCreatedThenReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host_key")

	first, err := loadOrCreateHostKey(path)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("key file not written: %v", err)
	}

	second, err := loadOrCreateHostKey(path)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}

	got := ssh.FingerprintSHA256(second.PublicKey())
	want := ssh.FingerprintSHA256(first.PublicKey())
	if got != want {
		t.Errorf("fingerprint changed after reload: got %s, want %s", got, want)
	}
}

func TestHostKeyCorruptFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host_key")
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateHostKey(path); err == nil {
		t.Fatal("expected an error for a corrupt key file, got nil")
	}
}
