package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// logBuffer collects JSON log lines and is safe to read while the server
// writes to it.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) records(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

// waitFor polls the logs until a record matches, or fails the test.
func (b *logBuffer) waitFor(t *testing.T, match func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, rec := range b.records(t) {
			if match(rec) {
				return rec
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no matching log record; got:\n%s", b.buf.String())
	return nil
}

func msgIs(msg string) func(map[string]any) bool {
	return func(rec map[string]any) bool { return rec["msg"] == msg }
}

type testServer struct {
	addr string
	logs *logBuffer
	stop func() // cancels the server and waits for Serve to return
}

func startServer(t *testing.T, cfg Config) *testServer {
	t.Helper()
	if cfg.ServerVersion == "" {
		cfg.ServerVersion = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 10
	}
	if cfg.MaxConnsPerIP == 0 {
		cfg.MaxConnsPerIP = 10
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	logs := &logBuffer{}
	srv := NewServer(cfg, hostKey, slog.New(slog.NewJSONHandler(logs, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		srv.Serve(ctx, ln)
		close(served)
	}()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-served:
			case <-time.After(3 * time.Second):
				t.Error("server did not shut down within 3s")
			}
		})
	}
	t.Cleanup(stop)
	return &testServer{addr: ln.Addr().String(), logs: logs, stop: stop}
}

func dialSSH(addr string, auth ssh.AuthMethod) error {
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err == nil {
		client.Close()
	}
	return err
}

func TestBannerLooksLikeOpenSSH(t *testing.T) {
	ts := startServer(t, Config{})

	conn, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if want := "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"; line != want {
		t.Errorf("banner = %q, want %q", line, want)
	}
}

func TestPasswordAttemptIsLoggedAndRejected(t *testing.T) {
	ts := startServer(t, Config{})

	if err := dialSSH(ts.addr, ssh.Password("hunter2")); err == nil {
		t.Fatal("login succeeded; every login must be rejected")
	}

	attempt := ts.logs.waitFor(t, func(rec map[string]any) bool {
		return rec["msg"] == "auth attempt" && rec["method"] == "password"
	})
	if attempt["user"] != "root" || attempt["password"] != "hunter2" {
		t.Errorf("wrong credentials logged: %v", attempt)
	}
	if v, _ := attempt["client_version"].(string); !strings.HasPrefix(v, "SSH-2.0-Go") {
		t.Errorf("client_version = %q, want the Go client's version", v)
	}

	// Every line of the connection carries the same session ID.
	opened := ts.logs.waitFor(t, msgIs("connection opened"))
	closed := ts.logs.waitFor(t, msgIs("connection closed"))
	session, _ := opened["session"].(string)
	if session == "" {
		t.Fatal("connection opened has no session ID")
	}
	if attempt["session"] != session || closed["session"] != session {
		t.Errorf("session IDs differ: opened=%v attempt=%v closed=%v",
			session, attempt["session"], closed["session"])
	}
}

func TestPublicKeyAttemptIsLogged(t *testing.T) {
	ts := startServer(t, Config{})

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	if err := dialSSH(ts.addr, ssh.PublicKeys(clientKey)); err == nil {
		t.Fatal("login succeeded; every login must be rejected")
	}

	attempt := ts.logs.waitFor(t, func(rec map[string]any) bool {
		return rec["msg"] == "auth attempt" && rec["method"] == "publickey"
	})
	if want := ssh.FingerprintSHA256(clientKey.PublicKey()); attempt["key_fingerprint"] != want {
		t.Errorf("key_fingerprint = %v, want %s", attempt["key_fingerprint"], want)
	}
	if attempt["key_type"] != ssh.KeyAlgoED25519 {
		t.Errorf("key_type = %v, want %s", attempt["key_type"], ssh.KeyAlgoED25519)
	}
}

func TestEachConnectionGetsItsOwnSession(t *testing.T) {
	ts := startServer(t, Config{})

	for range 2 {
		dialSSH(ts.addr, ssh.Password("x"))
	}

	deadline := time.Now().Add(3 * time.Second)
	sessions := map[any]bool{}
	for time.Now().Before(deadline) && len(sessions) < 2 {
		sessions = map[any]bool{}
		for _, rec := range ts.logs.records(t) {
			if rec["msg"] == "connection opened" {
				sessions[rec["session"]] = true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(sessions) != 2 {
		t.Errorf("got %d distinct session IDs for 2 connections, want 2", len(sessions))
	}
}

// readBanner waits until the server has accepted conn and sent its banner.
func readBanner(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatalf("no banner: %v", err)
	}
}

// expectClosed checks that the server closes conn without sending anything.
func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("expected the connection to be closed, read %d bytes, err %v", n, err)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection is still open")
	}
}

func TestPerIPConnectionLimit(t *testing.T) {
	ts := startServer(t, Config{MaxConnsPerIP: 1})

	first, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	readBanner(t, first) // the first connection holds the only slot

	second, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	expectClosed(t, second)
	ts.logs.waitFor(t, msgIs("connection rejected"))

	// Once the first connection is gone, its slot is free again.
	first.Close()
	ts.logs.waitFor(t, msgIs("connection closed"))
	third, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	readBanner(t, third)
}

func TestHandshakeTimeoutClosesIdleConnection(t *testing.T) {
	ts := startServer(t, Config{HandshakeTimeout: 200 * time.Millisecond})

	conn, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Never send our version line; the server must hang up on its own.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.Copy(io.Discard, conn); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("server kept an idle connection open past the handshake timeout")
		}
	}
}

func TestShutdownClosesOpenConnections(t *testing.T) {
	ts := startServer(t, Config{})

	conn, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	readBanner(t, conn)

	ts.stop()
	expectClosed(t, conn)
	ts.logs.waitFor(t, msgIs("service stopped"))
}
