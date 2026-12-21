package main

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	hostKeyPath      = "host_ed25519"
	serverVersion    = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	handshakeTimeout = 30 * time.Second
)

func newServerConfig(hostKey ssh.Signer) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		ServerVersion: serverVersion,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			slog.Info("login attempt",
				"ip", meta.RemoteAddr().String(),
				"user", meta.User(),
				"password", string(password),
				"client_version", string(meta.ClientVersion()),
			)
			return nil, errors.New("permission denied")
		},
	}
	cfg.AddHostKey(hostKey)
	return cfg
}

func handleConnection(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	host, port, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		slog.Warn(err.Error())
		return
	}
	slog.Info("new connection", "ip", host, "port", port)

	sconn, _, _, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		slog.Info("connection closed", "ip", host, "port", port, "err", err)
		return
	}
	slog.Warn("unexpected successful login", "ip", host, "user", sconn.User())
	sconn.Close()
}

func main() {
	hostKey, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		slog.Error("host key", "err", err)
		os.Exit(1)
	}
	cfg := newServerConfig(hostKey)

	ln, err := net.Listen("tcp", "localhost:2222")
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
	defer ln.Close()
	slog.Info("service started", "address", ln.Addr(),
		"fingerprint", ssh.FingerprintSHA256(hostKey.PublicKey()))

	for {
		conn, err := ln.Accept()
		if err != nil {
			slog.Error(err.Error())
			return
		}
		go handleConnection(conn, cfg)
	}
}
