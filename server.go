package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Server accepts TCP connections and runs the fake SSH server on each one.
type Server struct {
	cfg     Config
	hostKey ssh.Signer
	log     *slog.Logger

	mu     sync.Mutex
	active int            // open connections in total
	perIP  map[string]int // open connections per source IP
	wg     sync.WaitGroup // tracks connection goroutines for shutdown
}

func NewServer(cfg Config, hostKey ssh.Signer, log *slog.Logger) *Server {
	return &Server{
		cfg:     cfg,
		hostKey: hostKey,
		log:     log,
		perIP:   make(map[string]int),
	}
}

// ListenAndServe listens on the configured address and serves until ctx is
// cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections on ln until ctx is cancelled, then closes every
// open connection and waits for their goroutines to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.log.Info("service started",
		"address", ln.Addr().String(),
		"banner", s.cfg.ServerVersion,
		"fingerprint", ssh.FingerprintSHA256(s.hostKey.PublicKey()),
	)

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}
			// A temporary failure (e.g. out of file descriptors) must not
			// stop the server. Pause briefly so we don't spin.
			s.log.Warn("accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.wg.Go(func() { s.handle(ctx, conn) })
	}

	s.log.Info("shutting down")
	s.wg.Wait()
	s.log.Info("service stopped")
	return nil
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	start := time.Now()

	ip, port, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		ip, port = conn.RemoteAddr().String(), ""
	}
	log := s.log.With("session", newSessionID(), "src_ip", ip, "src_port", port)

	if !s.acquire(ip) {
		log.Warn("connection rejected", "reason", "connection limit reached")
		return
	}
	defer s.release(ip)

	// Close the connection as soon as the server shuts down.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	log.Info("connection opened")
	reason := ""
	defer func() {
		log.Info("connection closed",
			"duration_ms", time.Since(start).Milliseconds(),
			"reason", reason,
		)
	}()

	// Without a deadline a silent client could hold its slot forever.
	if err := conn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout)); err != nil {
		reason = "set deadline: " + err.Error()
		return
	}
	sconn, _, _, err := ssh.NewServerConn(conn, s.sshConfig(log))
	if err != nil {
		// The normal ending: every login is rejected, so the client gives up,
		// times out or disconnects.
		reason = err.Error()
		return
	}
	// Unreachable while the auth callbacks reject everything.
	log.Error("unexpected successful login", "user", sconn.User())
	reason = "unexpected successful login"
	sconn.Close()
}

// acquire reserves a connection slot for ip, or reports false if the total
// or per-IP limit is reached.
func (s *Server) acquire(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.cfg.MaxConns || s.perIP[ip] >= s.cfg.MaxConnsPerIP {
		return false
	}
	s.active++
	s.perIP[ip]++
	return true
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	s.perIP[ip]--
	if s.perIP[ip] == 0 {
		delete(s.perIP, ip)
	}
}

// newSessionID returns a random ID that ties together all log lines of one
// connection.
func newSessionID() string {
	b := make([]byte, 8)
	rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}
