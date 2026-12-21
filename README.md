# SSH Honeypot

A low-interaction SSH honeypot written in Go. It looks like a stock
Ubuntu OpenSSH server, completes a real SSH handshake, logs every
login attempt, and lets nobody in.

The aim is to collect data on automated SSH attacks safely: who
connects, which credentials they try, and which clients they use.

> **Status: early development.** The SSH handshake and credential
> logging work. The fake shell, deployment tooling and analysis are on
> the [roadmap](#roadmap).

## Features

- **Real SSH protocol** built on
  [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh),
  so standard clients and scanners complete the key exchange.
- **Persistent host key.** An ed25519 key is generated on first start
  and reused afterwards, so the server fingerprint never changes. A
  changing fingerprint is an easy way to spot a honeypot.
- **OpenSSH-like banner:** `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`.
- **Credential capture.** Every password attempt is logged with the
  source IP, username, password and client version string.
- **No access, ever.** Every authentication attempt is rejected, and
  nothing an attacker sends is executed.
- **Handshake timeout.** Connections that don't finish authenticating
  within 30 seconds are closed.

## Requirements

- Go 1.27 or newer
- Any OpenSSH client for testing (built into Linux, macOS and Windows 10+)

## Quick start

```sh
git clone https://github.com/bartvla/ssh-honeypot.git
cd ssh-honeypot
go run .
```

On first start the honeypot creates `host_ed25519` in the working
directory and listens on `127.0.0.1:2222`:

```
INFO generated new host key path=host_ed25519
INFO service started address=127.0.0.1:2222 fingerprint=SHA256:tRfNB5u2...
```

To build a binary instead:

```sh
go build -o honeypot .
./honeypot
```

## Trying it out

Connect from a second terminal and type any password:

```sh
ssh -p 2222 root@127.0.0.1
```

The client sees an ordinary `Permission denied`, and the honeypot logs
the attempt:

```
INFO new connection ip=127.0.0.1 port=49716
INFO login attempt ip=127.0.0.1:49716 user=root password=secret123 client_version=SSH-2.0-OpenSSH_for_Windows_9.5
INFO connection closed ip=127.0.0.1 port=49716 err="..."
```

To check that the host key stays the same across restarts:

```sh
ssh-keyscan -t ed25519 -p 2222 127.0.0.1
```

## Configuration

Settings are constants in `main.go` for now. A config file is planned.

| Setting            | Default                                    | Purpose                                   |
|--------------------|--------------------------------------------|-------------------------------------------|
| Listen address     | `localhost:2222`                           | Where the honeypot accepts connections    |
| `hostKeyPath`      | `host_ed25519`                             | Where the private host key is stored      |
| `serverVersion`    | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` | Banner sent to clients                    |
| `handshakeTimeout` | `30s`                                      | Time allowed for handshake and login      |

## Project layout

```
.
├── main.go      # listener, SSH server config, connection handling
├── hostkey.go   # host key loading and generation
├── go.mod
└── go.sum
```

`host_ed25519` (the private key) and build output are listed in
`.gitignore` and must never be committed.

## Safety

A honeypot invites hostile traffic by design. Before exposing it to
the internet:

- **Never run it on your home or office network.** Use an isolated
  VPS that holds nothing of value.
- **Run it as an unprivileged user.** Keep the real SSH daemon on a
  different port and redirect port 22 to the honeypot (for example
  22 → 2222 with `iptables`) instead of running as root.
- **Restrict outbound traffic** from the host so a compromise can't be
  used to attack others.
- **Don't publish logs that contain credentials.** Attackers sometimes
  type real passwords they've stolen elsewhere.

By default the honeypot listens only on `127.0.0.1`, so it can't be
reached from outside until you change that on purpose.

Only deploy it on infrastructure you own or are authorised to use, and
check the laws on collecting network data where you are.

## Roadmap

- [x] TCP listener
- [x] SSH handshake with persistent host key and realistic banner
- [ ] Credential capture: public-key attempts, structured JSON logs with session IDs, tests
- [ ] Robustness: connection limits, log rotation, graceful shutdown, config file
- [ ] Deployment: non-root Docker image, VPS setup guide, egress firewall
- [ ] Fake shell: emulated commands and a virtual filesystem (no real command execution)
- [ ] Analysis: SQLite storage, GeoIP/ASN lookup, HASSH client fingerprinting, statistics
- [ ] Extras: web dashboard, alerts, session recordings, SCP/SFTP file capture
