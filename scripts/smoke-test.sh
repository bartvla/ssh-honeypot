#!/usr/bin/env bash
# Starts the image the way it should run in production (non-root, read-only,
# no capabilities) and checks it with a real SSH client.
#
# Usage: bash scripts/smoke-test.sh <image>
set -euo pipefail

image=${1:?usage: smoke-test.sh <image>}
name="honeypot-smoke-$$"
volume="$name-data"
password="smoke-test-password"
tmp=$(mktemp -d)

# Stop Git Bash on Windows from rewriting container paths such as /data.
export MSYS_NO_PATHCONV=1

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    docker logs "$name" >&2 || true
    exit 1
}

start() {
    docker run -d --name "$name" \
        --read-only --cap-drop ALL --security-opt no-new-privileges \
        --memory 128m --pids-limit 64 \
        -v "$volume:/data" -p 127.0.0.1::2222 \
        "$image" >/dev/null
    # A container that crashed on startup has no published port.
    port=$(docker port "$name" 2222/tcp 2>/dev/null | head -n 1 | sed 's/.*://') ||
        fail "container exited on startup"
}

# Prints the server's public host key, waiting up to ~10s for it to start.
host_key() {
    local key
    for _ in $(seq 20); do
        key=$(ssh-keyscan -T 2 -t ed25519 -p "$port" 127.0.0.1 2>/dev/null | awk '{print $3}') || true
        if [[ -n $key ]]; then
            echo "$key"
            return
        fi
        sleep 0.5
    done
    return 1
}

user=$(docker image inspect --format '{{.Config.User}}' "$image")
if [[ -z $user || $user == 0* || $user == root* ]]; then
    echo "FAIL: image runs as root (user '$user')" >&2
    exit 1
fi
echo "ok: image runs as non-root user $user"

start
first_key=$(host_key) || fail "server did not start"
echo "ok: server answers with an SSH host key"

# ssh only reads passwords from a terminal or from an askpass program.
printf '#!/bin/sh\necho %s\n' "$password" >"$tmp/askpass"
chmod +x "$tmp/askpass"
if SSH_ASKPASS="$tmp/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=x \
    ssh -F /dev/null -p "$port" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
    -o ConnectTimeout=5 \
    root@127.0.0.1 true </dev/null 2>"$tmp/ssh.err"; then
    fail "login succeeded; every login must be rejected"
fi
grep -q "Permission denied" "$tmp/ssh.err" || fail "unexpected ssh error: $(cat "$tmp/ssh.err")"
docker logs "$name" >"$tmp/log" 2>&1
grep -q "\"password\":\"$password\"" "$tmp/log" || fail "password attempt was not logged"
echo "ok: login rejected and logged"

docker stop -t 5 "$name" >/dev/null
code=$(docker inspect --format '{{.State.ExitCode}}' "$name")
[[ $code == 0 ]] || fail "exit code $code after docker stop, want 0"
docker logs "$name" >"$tmp/log" 2>&1
grep -q '"msg":"service stopped"' "$tmp/log" || fail "no clean shutdown on SIGTERM"
echo "ok: clean shutdown on SIGTERM"

docker rm "$name" >/dev/null
start
second_key=$(host_key) || fail "server did not start again"
[[ $second_key == "$first_key" ]] || fail "host key changed after recreating the container"
echo "ok: host key survives recreating the container"

echo "PASS"
