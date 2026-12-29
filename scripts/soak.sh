#!/usr/bin/env bash
# Repeatable soak & bounded-memory stress test for `noshor serve` under continuous
# rekeying transfers + concurrent slow, half-open, and malformed hostile peers.
#
# Usage:
#   scripts/soak.sh [--seconds 180]
#   OPENSSH_DIR=/path/to/openssh-10.7 NOSHOR_BIN=/tmp/noshor-bin scripts/soak.sh --seconds 180
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENSSH_DIR="${OPENSSH_DIR:-$HOME/.local/openssh-10.7}"
NOSHOR_BIN="${NOSHOR_BIN:-/tmp/noshor-bin}"
DURATION_SECS=180

while [[ $# -gt 0 ]]; do
    case "$1" in
        --seconds)
            DURATION_SECS="$2"
            shift 2
            ;;
        -h|--help)
            echo "usage: $0 [--seconds N]"
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

SSH_BIN="$OPENSSH_DIR/bin/ssh"
SSH_KEYGEN="$OPENSSH_DIR/bin/ssh-keygen"
if [[ ! -x "$SSH_BIN" || ! -x "$SSH_KEYGEN" ]]; then
    echo "ERROR: OpenSSH 10.7 binaries not found in $OPENSSH_DIR/bin" >&2
    exit 1
fi

if [[ ! -x "$NOSHOR_BIN" ]]; then
    echo "Building noshor release binary..."
    (cd "$REPO_ROOT" && blood build noshor.main -o "$NOSHOR_BIN" --release --frozen)
fi

TMP="$(mktemp -d /tmp/noshor-soak.XXXXXX)"
SERVE_PID=""
WORKER_PIDS=()

cleanup() {
    for pid in "${WORKER_PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    if [[ -n "$SERVE_PID" ]]; then
        kill "$SERVE_PID" 2>/dev/null || true
        wait "$SERVE_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -p "$TMP/sftp-root" "$TMP/home/.config/noshor" "$TMP/logs"

# Generate throwaway host + user keys.
"$NOSHOR_BIN" key new -f "$TMP/host_mldsa" -C "soak-host" >/dev/null
"$NOSHOR_BIN" key new -f "$TMP/user_mldsa" -C "soak-user" >/dev/null
"$SSH_KEYGEN" -t ecdsa -b 384 -N "" -f "$TMP/user_p384" -C "soak-p384" >/dev/null 2>&1

CURRENT_USER="$(id -un)"
{
    cat "$TMP/user_mldsa.pub"
    cat "$TMP/user_p384.pub"
} > "$TMP/authorized_keys"

# Pick an unused loopback port.
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

echo "=== noshor soak & bounded-memory test ==="
echo "duration:  ${DURATION_SECS}s"
echo "port:      127.0.0.1:${PORT}"
echo "openssh:   $("$SSH_BIN" -V 2>&1)"

# Start noshor serve with strict bounded-resource settings.
HOME="$TMP/home" "$NOSHOR_BIN" serve \
    --listen 127.0.0.1 \
    --port "$PORT" \
    --host-key "$TMP/host_mldsa" \
    --authorized-keys "$TMP/authorized_keys" \
    --sftp-root "$TMP/sftp-root" \
    --max-connections 32 \
    --max-unauth 8 \
    --handshake-timeout 3 \
    --auth-timeout 5 \
    --idle-timeout 30 \
    >"$TMP/logs/serve.out" 2>"$TMP/logs/serve.err" &
SERVE_PID="$!"

# Wait for server to accept connections.
for _ in $(seq 1 50); do
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$PORT),0.2); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if ! kill -0 "$SERVE_PID" 2>/dev/null; then
    echo "ERROR: noshor serve failed to start" >&2
    cat "$TMP/logs/serve.err" >&2
    exit 1
fi

# Trust the host key for noshor client and OpenSSH client.
TRUST_FILE="$TMP/known_hosts_noshor"
PROBE_JSON="$("$NOSHOR_BIN" probe --json -p "$PORT" 127.0.0.1)"
HOST_FP="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["host_key"]["sha256"])' "$PROBE_JSON")"
"$NOSHOR_BIN" trust add --trust-file "$TRUST_FILE" -p "$PORT" 127.0.0.1 --fingerprint "$HOST_FP" >/dev/null
printf '[127.0.0.1]:%s %s\n' "$PORT" "$(cat "$TMP/host_mldsa.pub")" > "$TMP/known_hosts"

# Prepare payload files for continuous transfers.
dd if=/dev/urandom of="$TMP/rekey_payload.bin" bs=1024 count=512 status=none
REKEY_SHA="$(sha256sum "$TMP/rekey_payload.bin" | awk '{print $1}')"
dd if=/dev/urandom of="$TMP/sftp_payload.bin" bs=1024 count=128 status=none
SFTP_SHA="$(sha256sum "$TMP/sftp_payload.bin" | awk '{print $1}')"

STOP_FILE="$TMP/stop"

# Worker 1: Continuous OpenSSH 10.7 rekeying transfers (512 KiB per session, RekeyLimit 64K).
(
    sessions=0
    failures=0
    rekeys=0
    bytes=0
    while [[ ! -f "$STOP_FILE" ]]; do
        if "$SSH_BIN" -v \
            -F /dev/null \
            -o BatchMode=yes \
            -o StrictHostKeyChecking=yes \
            -o UserKnownHostsFile="$TMP/known_hosts" \
            -o IdentitiesOnly=yes \
            -o KexAlgorithms=mlkem768x25519-sha256 \
            -o Ciphers=aes256-gcm@openssh.com \
            -o RekeyLimit=64K \
            -i "$TMP/user_p384" \
            -p "$PORT" \
            "${CURRENT_USER}@127.0.0.1" \
            "sha256sum" < "$TMP/rekey_payload.bin" >"$TMP/rekey.out" 2>"$TMP/rekey.err"; then
            got="$(awk '{print $1}' "$TMP/rekey.out")"
            if [[ "$got" == "$REKEY_SHA" ]]; then
                sessions=$((sessions + 1))
                bytes=$((bytes + 524288))
                # Initial NEWKEYS is 1; every additional SSH2_MSG_NEWKEYS sent is a completed rekey.
                nk="$(grep -c 'SSH2_MSG_NEWKEYS sent' "$TMP/rekey.err" || true)"
                if [[ "$nk" -gt 1 ]]; then
                    rekeys=$((rekeys + nk - 1))
                fi
            else
                failures=$((failures + 1))
            fi
        else
            failures=$((failures + 1))
            sleep 0.1
        fi
    done
    printf 'rekey_sessions=%d\nrekey_failures=%d\nrekeys_completed=%d\nrekey_bytes=%d\n' \
        "$sessions" "$failures" "$rekeys" "$bytes" > "$TMP/stats_rekey.txt"
) &
WORKER_PIDS+=("$!")

# Worker 2: Continuous noshor SFTP upload + download + SHA-256 verification.
(
    ops=0
    failures=0
    bytes=0
    idx=0
    while [[ ! -f "$STOP_FILE" ]]; do
        idx=$((idx + 1))
        remote="${CURRENT_USER}@127.0.0.1:/soak_${idx}.bin"
        if "$NOSHOR_BIN" cp -p "$PORT" --trust-file "$TRUST_FILE" -i "$TMP/user_mldsa" --no-agent "$TMP/sftp_payload.bin" "$remote" >/dev/null 2>&1 \
           && "$NOSHOR_BIN" cp -p "$PORT" --trust-file "$TRUST_FILE" -i "$TMP/user_mldsa" --no-agent "$remote" "$TMP/sftp_back.bin" >/dev/null 2>&1; then
            got="$(sha256sum "$TMP/sftp_back.bin" | awk '{print $1}')"
            if [[ "$got" == "$SFTP_SHA" ]]; then
                ops=$((ops + 1))
                bytes=$((bytes + 262144))
            else
                failures=$((failures + 1))
            fi
            rm -f "$TMP/sftp-root/soak_${idx}.bin" "$TMP/sftp_back.bin"
        else
            failures=$((failures + 1))
            sleep 0.1
        fi
    done
    printf 'sftp_roundtrips=%d\nsftp_failures=%d\nsftp_bytes=%d\n' \
        "$ops" "$failures" "$bytes" > "$TMP/stats_sftp.txt"
) &
WORKER_PIDS+=("$!")

# Worker 3: Concurrent hostile peers (half-open, slow-drip, malformed garbage, oversized headers).
python3 - "$PORT" "$STOP_FILE" "$TMP/stats_hostile.txt" <<'PY' &
import os, random, socket, sys, threading, time

port = int(sys.argv[1])
stop_file = sys.argv[2]
stats_path = sys.argv[3]

counts = {
    "half_open": 0,
    "slow_drip": 0,
    "malformed_garbage": 0,
    "oversized_packet": 0,
    "bad_banner": 0,
}
lock = threading.Lock()

def bump(k):
    with lock:
        counts[k] += 1

def half_open_worker():
    while not os.path.exists(stop_file):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            bump("half_open")
            # Hold open silently until server disconnects or 4s elapses.
            s.settimeout(4.0)
            try:
                while s.recv(64):
                    pass
            except Exception:
                pass
            s.close()
        except Exception:
            time.sleep(0.1)

def slow_drip_worker():
    banner = b"SSH-2.0-slowhostile\r\n"
    while not os.path.exists(stop_file):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            bump("slow_drip")
            s.settimeout(1.0)
            for b in banner:
                if os.path.exists(stop_file):
                    break
                s.sendall(bytes([b]))
                time.sleep(0.15)
            s.close()
        except Exception:
            time.sleep(0.1)

def malformed_worker():
    rng = random.Random(0x50a4c0de)
    while not os.path.exists(stop_file):
        mode = rng.randrange(3)
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            s.settimeout(0.5)
            if mode == 0:
                bump("bad_banner")
                s.sendall(b"SSH-1.99-legacy\r\n" + os.urandom(64))
            elif mode == 1:
                bump("oversized_packet")
                s.sendall(b"SSH-2.0-evil\r\n\xff\xff\xff\xff\x04" + os.urandom(128))
            else:
                bump("malformed_garbage")
                s.sendall(b"SSH-2.0-evil\r\n" + os.urandom(rng.randint(16, 4096)))
            try:
                s.recv(256)
            except Exception:
                pass
            s.close()
        except Exception:
            pass
        time.sleep(0.05)

threads = [
    threading.Thread(target=half_open_worker, daemon=True),
    threading.Thread(target=half_open_worker, daemon=True),
    threading.Thread(target=slow_drip_worker, daemon=True),
    threading.Thread(target=malformed_worker, daemon=True),
    threading.Thread(target=malformed_worker, daemon=True),
]
for t in threads:
    t.start()
while not os.path.exists(stop_file):
    time.sleep(0.2)
for t in threads:
    t.join(timeout=5.0)

with open(stats_path, "w") as f:
    for k, v in counts.items():
        f.write(f"hostile_{k}={v}\n")
    f.write(f"hostile_total={sum(counts.values())}\n")
PY
WORKER_PIDS+=("$!")

# Sample RSS (KiB), VmHWM (KiB), and open FD count every 2 seconds.
SAMPLE_FILE="$TMP/rss_samples.csv"
echo "elapsed_s,vm_rss_kib,vm_hwm_kib,open_fds" > "$SAMPLE_FILE"

START_TS="$(date +%s)"
INIT_RSS=""
PEAK_RSS=0
PEAK_FDS=0
SAMPLES=0

while true; do
    NOW="$(date +%s)"
    ELAPSED=$((NOW - START_TS))
    if ! kill -0 "$SERVE_PID" 2>/dev/null; then
        echo "ERROR: noshor serve exited unexpectedly at t=${ELAPSED}s!" >&2
        cat "$TMP/logs/serve.err" >&2
        exit 1
    fi
    RSS="$(awk '/^VmRSS:/ {print $2}' "/proc/$SERVE_PID/status" 2>/dev/null || echo 0)"
    HWM="$(awk '/^VmHWM:/ {print $2}' "/proc/$SERVE_PID/status" 2>/dev/null || echo 0)"
    FDS="$(ls -1 "/proc/$SERVE_PID/fd" 2>/dev/null | wc -l | tr -d ' ')"
    if [[ -z "$INIT_RSS" ]]; then
        INIT_RSS="$RSS"
    fi
    if [[ "$RSS" -gt "$PEAK_RSS" ]]; then
        PEAK_RSS="$RSS"
    fi
    if [[ "$FDS" -gt "$PEAK_FDS" ]]; then
        PEAK_FDS="$FDS"
    fi
    SAMPLES=$((SAMPLES + 1))
    echo "${ELAPSED},${RSS},${HWM},${FDS}" >> "$SAMPLE_FILE"
    if [[ "$ELAPSED" -ge "$DURATION_SECS" ]]; then
        break
    fi
    sleep 2
done

# Stop workers and wait for them to finish cleanly.
touch "$STOP_FILE"
for pid in "${WORKER_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
done
WORKER_PIDS=()

# Allow in-flight server connections to close and sample post-soak RSS + FDs.
sleep 4
FINAL_RSS="$(awk '/^VmRSS:/ {print $2}' "/proc/$SERVE_PID/status" 2>/dev/null || echo 0)"
FINAL_HWM="$(awk '/^VmHWM:/ {print $2}' "/proc/$SERVE_PID/status" 2>/dev/null || echo 0)"
FINAL_FDS="$(ls -1 "/proc/$SERVE_PID/fd" 2>/dev/null | wc -l | tr -d ' ')"

# Final health check: verify server still serves a clean authenticated exec.
HEALTH="$("$NOSHOR_BIN" -p "$PORT" --trust-file "$TRUST_FILE" -i "$TMP/user_mldsa" --no-agent "${CURRENT_USER}@127.0.0.1" "echo soak-ok")"
if [[ "$HEALTH" != "soak-ok" ]]; then
    echo "ERROR: post-soak health check failed (got: '$HEALTH')" >&2
    exit 1
fi

# Print summary metrics.
echo ""
echo "=== noshor soak summary ==="
echo "elapsed_s:          $(( $(date +%s) - START_TS ))"
echo "rss_samples:        $SAMPLES"
echo "initial_rss_kib:    $INIT_RSS"
echo "peak_rss_kib:       $PEAK_RSS"
echo "final_rss_kib:      $FINAL_RSS"
echo "kernel_vmhwm_kib:   $FINAL_HWM"
echo "peak_open_fds:      $PEAK_FDS"
echo "final_open_fds:     $FINAL_FDS"
cat "$TMP/stats_rekey.txt" "$TMP/stats_sftp.txt" "$TMP/stats_hostile.txt"
echo "post_soak_health:   ok"

# Bounded-memory and bounded-FD assertions.
MAX_ALLOWED_RSS_KIB=65536
if [[ "$PEAK_RSS" -gt "$MAX_ALLOWED_RSS_KIB" ]]; then
    echo "FAIL: peak RSS (${PEAK_RSS} KiB) exceeded bound (${MAX_ALLOWED_RSS_KIB} KiB)" >&2
    exit 1
fi
if [[ "$FINAL_FDS" -gt 16 ]]; then
    echo "FAIL: post-soak open FDs (${FINAL_FDS}) exceeded bound (16)" >&2
    exit 1
fi

source "$TMP/stats_rekey.txt"
source "$TMP/stats_sftp.txt"
if [[ "$rekey_sessions" -lt 1 || "$rekeys_completed" -lt 1 ]]; then
    echo "FAIL: expected completed rekeying sessions (sessions=$rekey_sessions, rekeys=$rekeys_completed)" >&2
    exit 1
fi
if [[ "$sftp_roundtrips" -lt 1 ]]; then
    echo "FAIL: expected completed SFTP roundtrips (sftp_roundtrips=$sftp_roundtrips)" >&2
    exit 1
fi

echo "PASS: memory and file descriptors stayed bounded across soak"
