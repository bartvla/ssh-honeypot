package main

import (
	"errors"
	"log/slog"
	"strings"

	"golang.org/x/crypto/ssh"
)

var errAuthDenied = errors.New("permission denied")

// sshConfig builds the SSH server config for one connection. It is built per
// connection so the auth callbacks log with that connection's session ID.
//
// Only "publickey" and "password" are offered: that is what a stock Ubuntu
// OpenSSH server offers (KbdInteractiveAuthentication is off by default), so
// offering more would make the honeypot easier to fingerprint.
func (s *Server) sshConfig(log *slog.Logger) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		ServerVersion: s.cfg.ServerVersion,

		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			log.Info("auth attempt",
				"method", "password",
				"user", meta.User(),
				"password", string(password),
				"client_version", string(meta.ClientVersion()),
			)
			return nil, errAuthDenied
		},

		// Called when a client offers a key. We refuse every key, so clients
		// never get as far as signing with it, but the offered public key
		// itself is useful: botnets often reuse the same keys.
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			log.Info("auth attempt",
				"method", "publickey",
				"user", meta.User(),
				"key_type", key.Type(),
				"key_fingerprint", ssh.FingerprintSHA256(key),
				"public_key", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
				"client_version", string(meta.ClientVersion()),
			)
			return nil, errAuthDenied
		},
	}
	cfg.AddHostKey(s.hostKey)
	return cfg
}
