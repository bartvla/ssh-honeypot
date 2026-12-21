# SSH Honeypot

A low-interaction SSH honeypot written in Go. It looks like a stock
Ubuntu OpenSSH server, completes a real SSH handshake, logs every
login attempt as structured JSON, and lets nobody in.

The aim is to collect data on automated SSH attacks safely: who
connects, which credentials and keys they try, and which clients they
use.

> **Status: active development.** Credential capture, connection
> limits and configuration work. Deployment tooling, the fake shell and
> analysis are on the [roadmap](#roadmap).

## Features

- **Real SSH protocol** built on
  [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh),
  so standard clients and scanners complete the key exchange.
- **Looks like Ubuntu OpenSSH.** It sends the banner
  `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` and offers the same login
  methods as a default Ubuntu server: `publickey` and `password`.
- **Persistent host key.** An ed25519 key is generated on first start
  and reused afterwards, so the server fingerprint never changes. A
  changing fingerprint is an easy way to spot a honeypot.
- **Credential capture:**
  - for password attempts, the username and password;
  - for key attempts, the username, key type, SHA256 fingerprint and
    full public key (botnets often reuse the same keys);
  - for both, the client's version string.
- **Structured JSON logs.** Every line of a connection carries the same
  random `session` ID. Logs go to stdout and optionally to a file that
  is rotated automatically.
- **No access, ever.** Every authentication attempt is rejected, and
  nothing an attacker sends is executed.
- **Resource protection:**
  - limits on concurrent connections, in total and per source IP;
  - a timeout on the handshake and login;
  - an `Accept` loop that survives temporary errors.
- **Graceful shutdown.** On `Ctrl+C` or `SIGTERM` (as sent by
  `docker stop`) it stops accepting connections, closes the open ones
  and logs each closure before exiting.
- **12-factor configuration.** Every setting is a command-line flag or
  an environment variable.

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
directory and listens on `127.0.0.1:2222`.

To build a binary instead:

```sh
go build -o honeypot .
./honeypot -log-file honeypot.log
```

## Trying it out

Connect from a second terminal and type any password:

```sh
ssh -p 2222 root@127.0.0.1
```

The client sees an ordinary `Permission denied`. The honeypot logs one
JSON object per line (shortened here):

```json
{"time":"...","level":"INFO","msg":"connection opened","session":"d9d1fbb31d36404f","src_ip":"127.0.0.1","src_port":"58552"}
{"time":"...","level":"INFO","msg":"auth attempt","session":"d9d1fbb31d36404f","src_ip":"127.0.0.1","src_port":"58552","method":"publickey","user":"admin","key_type":"ssh-ed25519","key_fingerprint":"SHA256:4f1lOTkM...","public_key":"ssh-ed25519 AAAA...","client_version":"SSH-2.0-OpenSSH_for_Windows_9.5"}
{"time":"...","level":"INFO","msg":"auth attempt","session":"d9d1fbb31d36404f","src_ip":"127.0.0.1","src_port":"58552","method":"password","user":"admin","password":"secret123","client_version":"SSH-2.0-OpenSSH_for_Windows_9.5"}
{"time":"...","level":"INFO","msg":"connection closed","session":"d9d1fbb31d36404f","src_ip":"127.0.0.1","src_port":"58552","duration_ms":38,"reason":"..."}
```

Because the logs are JSON, they're easy to query, for example with
[`jq`](https://jqlang.org/):

```sh
# Most-tried passwords
jq -r 'select(.method == "password") | .password' honeypot.log | sort | uniq -c | sort -rn | head
```

### Log events

| `msg`                 | When                                              |
|-----------------------|---------------------------------------------------|
| `service started`     | On startup, with address, banner and fingerprint  |
| `connection opened`   | A client connected                                |
| `auth attempt`        | A client tried a password (`method: password`) or a key (`method: publickey`) |
| `connection rejected` | A connection limit was reached                    |
| `connection closed`   | The connection ended, with `duration_ms` and `reason` |
| `service stopped`     | Shutdown finished                                 |

## Configuration

Each setting can be passed as a flag or an environment variable. If
both are set, the flag wins. Run `./honeypot -h` for the full list.

| Flag                | Environment variable         | Default                                    | Purpose |
|---------------------|------------------------------|--------------------------------------------|---------|
| `-listen`           | `HONEYPOT_LISTEN`            | `127.0.0.1:2222`                           | Address to listen on |
| `-hostkey`          | `HONEYPOT_HOSTKEY`           | `host_ed25519`                             | Host private key path, created if missing |
| `-banner`           | `HONEYPOT_BANNER`            | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` | Version banner sent to clients |
| `-log-file`         | `HONEYPOT_LOG_FILE`          | *(empty: stdout only)*                     | Also log to this file (rotated at 100 MB, 10 compressed backups) |
| `-timeout`          | `HONEYPOT_TIMEOUT`           | `30s`                                      | Time a client has for the handshake and login |
| `-max-conns`        | `HONEYPOT_MAX_CONNS`         | `200`                                      | Concurrent connections in total |
| `-max-conns-per-ip` | `HONEYPOT_MAX_CONNS_PER_IP`  | `5`                                        | Concurrent connections from one IP |

## Testing

```sh
go test -race ./...
```

The tests start the server on a random local port and check its
behaviour against real SSH clients:

- the banner, and that password and key attempts are logged and
  rejected;
- that session IDs are consistent within a connection and unique
  across connections;
- the per-IP limit, the handshake timeout and shutdown;
- host key persistence and configuration parsing.

## Project layout

```
.
├── main.go         # entry point: config, logger, signal handling
├── config.go       # flags and environment variables
├── logging.go      # JSON logger with optional rotated log file
├── server.go       # accept loop, connection limits, sessions, shutdown
├── auth.go         # SSH server config and credential logging
├── hostkey.go      # host key loading and generation
└── *_test.go       # tests
```

`host_ed25519` (the private key), log files and build output are
listed in `.gitignore` and must never be committed.

## Known limitations

A careful attacker can still tell this apart from real OpenSSH:

- **Login method order.** After a failed login the client sees
  `(password,publickey)`, while OpenSSH lists `(publickey,password)`.
  The order is fixed inside `x/crypto/ssh`.
- **Host key types.** Only an ed25519 host key is offered. A real
  server also has RSA and ECDSA keys, which `ssh-keyscan` reveals.
- **Algorithm lists.** The key exchange and cipher lists come from
  `x/crypto/ssh` and don't match OpenSSH exactly, so tools that
  fingerprint servers (such as HASSHServer) can tell them apart.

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
- [x] Credential capture: passwords and public keys, JSON logs with session IDs, tests
- [x] Robustness: connection limits, timeouts, log rotation, graceful shutdown, flag/env config
- [ ] Deployment:
  - non-root Docker image;
  - GitHub Actions CI (test, lint, build and push the image);
  - VPS provisioned with Terraform/Ansible;
  - 22 → 2222 redirect and blocked outbound traffic;
  - log shipping and monitoring.
- [ ] Fake shell: emulated commands and a virtual filesystem (no real command execution)
- [ ] Analysis: SQLite storage, GeoIP/ASN lookup, HASSH client fingerprinting, statistics
- [ ] Extras: web dashboard, alerts, session recordings, SCP/SFTP file capture
