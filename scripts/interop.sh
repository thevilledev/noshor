#!/usr/bin/env bash
# Repeatable interoperability test suite for noshor <-> OpenSSH 10.7 (and legacy OpenSSH < 9.9).
# Runs strictly on 127.0.0.1 with ephemeral high ports and throwaway keys in /tmp.
# Never touches ~/.ssh or system sshd.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NOSHOR_BIN="${NOSHOR_BIN:-$REPO_ROOT/noshor-bin}"

# Locate OpenSSH 10.7 binaries
if [[ -n "${OPENSSH_DIR:-}" ]]; then
    OSSH="$OPENSSH_DIR"
elif [[ -x "$HOME/.local/openssh-10.7/bin/ssh" ]]; then
    OSSH="$HOME/.local/openssh-10.7"
else
    echo "ERROR: OpenSSH 10.7 not found. Set OPENSSH_DIR to an OpenSSH 10.7+ install prefix." >&2
    exit 1
fi

OSSH_SSH="$OSSH/bin/ssh"
OSSH_SFTP="$OSSH/bin/sftp"
OSSH_KEYGEN="$OSSH/bin/ssh-keygen"
OSSH_AGENT="$OSSH/bin/ssh-agent"
OSSH_ADD="$OSSH/bin/ssh-add"
OSSH_SSHD="$OSSH/sbin/sshd"
OSSH_SFTP_SERVER="$OSSH/libexec/sftp-server"

LEGACY_SSHD="${LEGACY_SSHD:-/usr/sbin/sshd}"
LEGACY_SSH="${LEGACY_SSH:-/usr/bin/ssh}"

for bin in "$OSSH_SSH" "$OSSH_SFTP" "$OSSH_KEYGEN" "$OSSH_AGENT" "$OSSH_ADD" "$OSSH_SSHD" "$OSSH_SFTP_SERVER"; do
    if [[ ! -x "$bin" ]]; then
        echo "ERROR: required OpenSSH 10.7 binary missing: $bin" >&2
        exit 1
    fi
done

if [[ ! -x "$NOSHOR_BIN" ]]; then
    echo "Building noshor release binary at $NOSHOR_BIN..."
    (cd "$REPO_ROOT" && blood build noshor.main -o "$NOSHOR_BIN" --release --frozen)
fi

USER_NAME="$(id -un)"
WORKDIR="$(mktemp -d /tmp/noshor-interop.XXXXXX)"
PIDFILE="$WORKDIR/pids.txt"
: > "$PIDFILE"

register_pid() {
    echo "$1" >> "$PIDFILE"
}

unregister_pid() {
    local target="$1"
    if [[ -f "$PIDFILE" ]]; then
        grep -Fxv -- "$target" "$PIDFILE" > "$PIDFILE.tmp" 2>/dev/null || true
        mv "$PIDFILE.tmp" "$PIDFILE"
    fi
}

cleanup() {
    if [[ -f "$PIDFILE" ]]; then
        while IFS= read -r pid; do
            [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
        done < "$PIDFILE"
    fi
    wait 2>/dev/null || true
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

PASS_COUNT=0
FAIL_COUNT=0
RESULTS=()

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    RESULTS+=("PASS: $1")
    echo "  [PASS] $1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    RESULTS+=("FAIL: $1")
    echo "  [FAIL] $1" >&2
}

# Allocate a free TCP port on 127.0.0.1
alloc_port() {
    python3 -c '
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
'
}

wait_for_port() {
    local port="$1"
    python3 -c '
import socket, sys, time
port = int(sys.argv[1])
deadline = time.time() + 10.0
while time.time() < deadline:
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
        s.close()
        sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
' "$port"
}

stop_pid() {
    local pid="$1"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    unregister_pid "$pid"
}

start_openssh_sshd() {
    local cfg="$1"
    local port="$2"
    local log="$3"
    "$OSSH_SSHD" -D -e -f "$cfg" >"$log" 2>&1 &
    local pid=$!
    register_pid "$pid"
    if ! wait_for_port "$port"; then
        echo "ERROR: OpenSSH sshd failed to listen on $port" >&2
        cat "$log" >&2 || true
        exit 1
    fi
    echo "$pid"
}

start_noshor_serve() {
    local port="$1"
    local log="$2"
    shift 2
    "$NOSHOR_BIN" serve --listen 127.0.0.1 -p "$port" "$@" >"$log" 2>&1 &
    local pid=$!
    register_pid "$pid"
    if ! wait_for_port "$port"; then
        echo "ERROR: noshor serve failed to listen on $port" >&2
        cat "$log" >&2 || true
        exit 1
    fi
    echo "$pid"
}

probe_sha256() {
    local port="$1"
    "$NOSHOR_BIN" probe --json -p "$port" 127.0.0.1 | python3 -c 'import sys, json; print(json.load(sys.stdin)["host_key"]["sha256"])'
}

run_pty_cmd() {
    # Runs a command under a real PTY and asserts expected substring in output.
    python3 - "$@" <<'PY'
import os, pty, select, subprocess, sys, time

expected = sys.argv[1]
cmd = sys.argv[2:]
master, slave = pty.openpty()
proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)

out = bytearray()
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            out.extend(chunk)
        except OSError:
            break
    if proc.poll() is not None:
        # drain remaining
        while True:
            r, _, _ = select.select([master], [], [], 0.05)
            if not r:
                break
            try:
                chunk = os.read(master, 4096)
                if not chunk:
                    break
                out.extend(chunk)
            except OSError:
                break
        break

os.close(master)
rc = proc.wait(timeout=5)
text = out.decode("utf-8", errors="replace")
if rc != 0 or expected not in text:
    sys.stderr.write(f"PTY cmd failed (rc={rc}), expected {expected!r}, got:\n{text}\n")
    sys.exit(1)
PY
}

echo "=== noshor Interoperability Suite ==="
echo "noshor:      $("$NOSHOR_BIN" --version)"
echo "OpenSSH 10+: $("$OSSH_SSH" -V 2>&1)"
if [[ -x "$LEGACY_SSHD" ]]; then
    echo "Legacy SSH:  $("$LEGACY_SSH" -V 2>&1)"
fi
echo "Workdir:     $WORKDIR"
echo

# ---------------------------------------------------------------------------
# Generate throwaway keys for all tests
# ---------------------------------------------------------------------------
mkdir -p "$WORKDIR/keys" "$WORKDIR/sftp_root" "$WORKDIR/local_files"

# Approved keys
"$NOSHOR_BIN" key new -f "$WORKDIR/keys/host_mldsa" -C "host-mldsa" >/dev/null
"$OSSH_KEYGEN" -t ecdsa -b 384 -N "" -f "$WORKDIR/keys/host_p384" -C "host-p384" -q
"$NOSHOR_BIN" key new -f "$WORKDIR/keys/user_mldsa" -C "user-mldsa" >/dev/null
"$OSSH_KEYGEN" -t ecdsa -b 384 -N "" -f "$WORKDIR/keys/user_p384" -C "user-p384" -q

# Refused keys
"$OSSH_KEYGEN" -t ed25519 -N "" -f "$WORKDIR/keys/refused_ed25519" -q
"$OSSH_KEYGEN" -t rsa -b 3072 -N "" -f "$WORKDIR/keys/refused_rsa" -q
"$OSSH_KEYGEN" -t ecdsa -b 256 -N "" -f "$WORKDIR/keys/refused_p256" -q

chmod 600 "$WORKDIR/keys/"*
cat "$WORKDIR/keys/user_mldsa.pub" "$WORKDIR/keys/user_p384.pub" > "$WORKDIR/authorized_keys"
chmod 600 "$WORKDIR/authorized_keys"

# Test payload for SFTP and rekey tests (300 KB deterministic binary)
python3 -c '
import hashlib, os, sys
path = sys.argv[1]
data = bytes((i * 131 + 17) & 0xff for i in range(300 * 1024))
with open(path, "wb") as f:
    f.write(data)
' "$WORKDIR/local_files/payload.bin"
PAYLOAD_SHA="$(sha256sum "$WORKDIR/local_files/payload.bin" | awk '{print $1}')"

mkdir -p "$WORKDIR/local_files/tree/sub"
echo "file-one-content" > "$WORKDIR/local_files/tree/a.txt"
echo "file-two-content" > "$WORKDIR/local_files/tree/sub/b.txt"

# ===========================================================================
# PART 1: OpenSSH 10.7 in both directions (all 4 host/user key combos + ops)
# ===========================================================================
echo "--- Part 1A: noshor client -> OpenSSH 10.7 sshd (all 4 key combos + exec/PTY/rekey/SFTP/agent) ---"

for host_type in mldsa p384; do
    if [[ "$host_type" == "mldsa" ]]; then
        HOST_KEY="$WORKDIR/keys/host_mldsa"
        HOST_ALG="ssh-mldsa87-p384"
    else
        HOST_KEY="$WORKDIR/keys/host_p384"
        HOST_ALG="ecdsa-sha2-nistp384"
    fi

    PORT="$(alloc_port)"
    CFG="$WORKDIR/sshd_${host_type}.cfg"
    LOG="$WORKDIR/sshd_${host_type}.log"
    cat > "$CFG" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $HOST_KEY
HostKeyAlgorithms $HOST_ALG
PubkeyAcceptedAlgorithms ssh-mldsa87-p384,ecdsa-sha2-nistp384
KexAlgorithms mlkem768x25519-sha256
Ciphers aes256-gcm@openssh.com
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
RekeyLimit 64K
PidFile $WORKDIR/sshd_${host_type}.pid
Subsystem sftp $OSSH_SFTP_SERVER
EOF
    SSHD_PID="$(start_openssh_sshd "$CFG" "$PORT" "$LOG")"
    TRUST_FILE="$WORKDIR/trust_${host_type}.kh"
    FP="$(probe_sha256 "$PORT")"
    "$NOSHOR_BIN" trust add --trust-file "$TRUST_FILE" -p "$PORT" 127.0.0.1 --fingerprint "$FP" >/dev/null

    for user_type in mldsa p384; do
        USER_KEY="$WORKDIR/keys/user_${user_type}"
        LABEL="noshor->openssh10.7 (kex=mlkem768x25519, host=${host_type}, user=${user_type})"

        # 1. exec (stdout + exit code)
        OUT="$("$NOSHOR_BIN" -p "$PORT" --trust-file "$TRUST_FILE" -i "$USER_KEY" --no-agent "${USER_NAME}@127.0.0.1" "echo ok-${host_type}-${user_type}")"
        if [[ "$OUT" == "ok-${host_type}-${user_type}" ]]; then
            pass "$LABEL exec"
        else
            fail "$LABEL exec (got: $OUT)"
        fi

        # 2. Rekey (transfer 300 KB across 64K RekeyLimit, verify SHA-256 + rekey in -v)
        REKEY_ERR="$WORKDIR/rekey_${host_type}_${user_type}.err"
        REKEY_SHA="$("$NOSHOR_BIN" -v -p "$PORT" --trust-file "$TRUST_FILE" -i "$USER_KEY" --no-agent "${USER_NAME}@127.0.0.1" "cat '$WORKDIR/local_files/payload.bin'" 2>"$REKEY_ERR" | sha256sum | awk '{print $1}')"
        if [[ "$REKEY_SHA" == "$PAYLOAD_SHA" ]] && grep -qi "rekey" "$REKEY_ERR"; then
            pass "$LABEL rekey (300KB across 64K RekeyLimit)"
        else
            fail "$LABEL rekey (sha=$REKEY_SHA expected=$PAYLOAD_SHA; err=$(cat "$REKEY_ERR"))"
        fi
    done

    # 3. PTY test
    if run_pty_cmd "PTY_OK_${host_type}" "$NOSHOR_BIN" -t -p "$PORT" --trust-file "$TRUST_FILE" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "sh -c 'tty >/dev/null && echo PTY_OK_${host_type}'"; then
        pass "noshor->openssh10.7 (host=${host_type}) PTY"
    else
        fail "noshor->openssh10.7 (host=${host_type}) PTY"
    fi

    # 4. SFTP upload, download, recursive copy via noshor cp
    SFTP_DST="$WORKDIR/ossh_sftp_${host_type}"
    mkdir -p "$SFTP_DST"
    "$NOSHOR_BIN" cp -p "$PORT" --trust-file "$TRUST_FILE" -i "$WORKDIR/keys/user_mldsa" --no-agent \
        "$WORKDIR/local_files/payload.bin" "${USER_NAME}@127.0.0.1:${SFTP_DST}/up.bin"
    "$NOSHOR_BIN" cp -p "$PORT" --trust-file "$TRUST_FILE" -i "$WORKDIR/keys/user_mldsa" --no-agent \
        "${USER_NAME}@127.0.0.1:${SFTP_DST}/up.bin" "$SFTP_DST/down.bin"
    DOWN_SHA="$(sha256sum "$SFTP_DST/down.bin" | awk '{print $1}')"
    "$NOSHOR_BIN" cp -r -p "$PORT" --trust-file "$TRUST_FILE" -i "$WORKDIR/keys/user_mldsa" --no-agent \
        "$WORKDIR/local_files/tree" "${USER_NAME}@127.0.0.1:${SFTP_DST}/tree_up"
    if [[ "$DOWN_SHA" == "$PAYLOAD_SHA" ]] && [[ "$(cat "$SFTP_DST/tree_up/sub/b.txt")" == "file-two-content" ]]; then
        pass "noshor->openssh10.7 (host=${host_type}) SFTP cp upload/download/recursive"
    else
        fail "noshor->openssh10.7 (host=${host_type}) SFTP cp"
    fi

    # 5. OpenSSH 10.7 ssh-agent with noshor --agent (both user key types)
    if [[ "$host_type" == "mldsa" ]]; then
        AGENT_SOCK="$WORKDIR/agent.sock"
        "$OSSH_AGENT" -D -a "$AGENT_SOCK" >"$WORKDIR/agent.log" 2>&1 &
        AGENT_PID=$!
        register_pid "$AGENT_PID"
        sleep 0.3
        SSH_AUTH_SOCK="$AGENT_SOCK" "$OSSH_ADD" "$WORKDIR/keys/user_mldsa" >/dev/null 2>&1
        OUT_AG="$(SSH_AUTH_SOCK="$AGENT_SOCK" "$NOSHOR_BIN" -p "$PORT" --trust-file "$TRUST_FILE" --agent "${USER_NAME}@127.0.0.1" "echo agent-mldsa-ok")"
        SSH_AUTH_SOCK="$AGENT_SOCK" "$OSSH_ADD" -D >/dev/null 2>&1
        SSH_AUTH_SOCK="$AGENT_SOCK" "$OSSH_ADD" "$WORKDIR/keys/user_p384" >/dev/null 2>&1
        OUT_AG2="$(SSH_AUTH_SOCK="$AGENT_SOCK" "$NOSHOR_BIN" -p "$PORT" --trust-file "$TRUST_FILE" --agent "${USER_NAME}@127.0.0.1" "echo agent-p384-ok")"
        stop_pid "$AGENT_PID"
        if [[ "$OUT_AG" == "agent-mldsa-ok" && "$OUT_AG2" == "agent-p384-ok" ]]; then
            pass "noshor->openssh10.7 via OpenSSH 10.7 ssh-agent (mldsa + p384)"
        else
            fail "noshor->openssh10.7 via OpenSSH 10.7 ssh-agent (got: $OUT_AG / $OUT_AG2)"
        fi
    fi

    stop_pid "$SSHD_PID"
done

echo
echo "--- Part 1B: OpenSSH 10.7 ssh/sftp -> noshor serve (all 4 key combos + exec/PTY/rekey/SFTP) ---"

for host_type in mldsa p384; do
    if [[ "$host_type" == "mldsa" ]]; then
        HOST_KEY="$WORKDIR/keys/host_mldsa"
        HOST_PUB="$WORKDIR/keys/host_mldsa.pub"
    else
        HOST_KEY="$WORKDIR/keys/host_p384"
        HOST_PUB="$WORKDIR/keys/host_p384.pub"
    fi

    PORT="$(alloc_port)"
    SFTP_ROOT="$WORKDIR/noshor_sftp_${host_type}"
    mkdir -p "$SFTP_ROOT"
    LOG="$WORKDIR/noshor_serve_${host_type}.log"
    SRV_PID="$(start_noshor_serve "$PORT" "$LOG" --host-key "$HOST_KEY" --authorized-keys "$WORKDIR/authorized_keys" --sftp-root "$SFTP_ROOT")"

    OSSH_KH="$WORKDIR/ossh_kh_${host_type}"
    echo "[127.0.0.1]:${PORT} $(cat "$HOST_PUB")" > "$OSSH_KH"

    for user_type in mldsa p384; do
        USER_KEY="$WORKDIR/keys/user_${user_type}"
        LABEL="openssh10.7->noshor (kex=mlkem768x25519, host=${host_type}, user=${user_type})"

        # 1. exec
        OUT="$("$OSSH_SSH" -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$OSSH_KH" \
            -o IdentitiesOnly=yes -o BatchMode=yes -i "$USER_KEY" -p "$PORT" \
            "${USER_NAME}@127.0.0.1" "echo ok-srv-${host_type}-${user_type}")"
        if [[ "$OUT" == "ok-srv-${host_type}-${user_type}" ]]; then
            pass "$LABEL exec"
        else
            fail "$LABEL exec (got: $OUT)"
        fi

        # 2. Rekey (OpenSSH client RekeyLimit=64K over 300KB transfer)
        REKEY_ERR="$WORKDIR/ossh_rekey_${host_type}_${user_type}.err"
        REKEY_SHA="$("$OSSH_SSH" -v -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$OSSH_KH" \
            -o IdentitiesOnly=yes -o BatchMode=yes -o RekeyLimit=64K -i "$USER_KEY" -p "$PORT" \
            "${USER_NAME}@127.0.0.1" "cat '$WORKDIR/local_files/payload.bin'" 2>"$REKEY_ERR" | sha256sum | awk '{print $1}')"
        if [[ "$REKEY_SHA" == "$PAYLOAD_SHA" ]] && grep -qi "rekey" "$REKEY_ERR"; then
            pass "$LABEL rekey (300KB across 64K RekeyLimit)"
        else
            fail "$LABEL rekey (sha=$REKEY_SHA expected=$PAYLOAD_SHA)"
        fi
    done

    # 3. PTY test
    if run_pty_cmd "SRV_PTY_OK_${host_type}" "$OSSH_SSH" -tt -F /dev/null -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$OSSH_KH" -o IdentitiesOnly=yes -o BatchMode=yes \
        -i "$WORKDIR/keys/user_mldsa" -p "$PORT" "${USER_NAME}@127.0.0.1" \
        "sh -c 'tty >/dev/null && echo SRV_PTY_OK_${host_type}'"; then
        pass "openssh10.7->noshor (host=${host_type}) PTY"
    else
        fail "openssh10.7->noshor (host=${host_type}) PTY"
    fi

    # 4. OpenSSH 10.7 sftp -> noshor serve --sftp-root
    SFTP_BATCH="$WORKDIR/sftp_batch_${host_type}.txt"
    cat > "$SFTP_BATCH" <<EOF
put $WORKDIR/local_files/payload.bin /uploaded.bin
get /uploaded.bin $WORKDIR/ossh_got_${host_type}.bin
mkdir /sub
rename /uploaded.bin /sub/moved.bin
ls /sub
rm /sub/moved.bin
rmdir /sub
EOF
    if "$OSSH_SFTP" -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$OSSH_KH" \
        -o IdentitiesOnly=yes -o BatchMode=yes -i "$WORKDIR/keys/user_mldsa" -P "$PORT" \
        -b "$SFTP_BATCH" "${USER_NAME}@127.0.0.1" >/dev/null 2>&1; then
        GOT_SHA="$(sha256sum "$WORKDIR/ossh_got_${host_type}.bin" | awk '{print $1}')"
        if [[ "$GOT_SHA" == "$PAYLOAD_SHA" ]]; then
            pass "openssh10.7 sftp -> noshor serve (host=${host_type}) put/get/mkdir/rename/ls/rm/rmdir"
        else
            fail "openssh10.7 sftp -> noshor serve (host=${host_type}) checksum mismatch"
        fi
    else
        fail "openssh10.7 sftp -> noshor serve (host=${host_type}) batch failed"
    fi

    stop_pid "$SRV_PID"
done

echo
echo "--- Part 1C: noshor client -> noshor serve (mlkem1024nistp384-sha384 + --strict) ---"
PORT="$(alloc_port)"
SFTP_STRICT="$WORKDIR/noshor_sftp_strict"
mkdir -p "$SFTP_STRICT"
SRV_PID="$(start_noshor_serve "$PORT" "$WORKDIR/noshor_strict.log" --strict --host-key "$WORKDIR/keys/host_mldsa" --authorized-keys "$WORKDIR/authorized_keys" --sftp-root "$SFTP_STRICT")"
TRUST_STRICT="$WORKDIR/trust_strict.kh"
FP_STRICT="$(probe_sha256 "$PORT")"
"$NOSHOR_BIN" trust add --trust-file "$TRUST_STRICT" --strict -p "$PORT" 127.0.0.1 --fingerprint "$FP_STRICT" >/dev/null

STRICT_ERR="$WORKDIR/strict_exec.err"
OUT_STRICT="$("$NOSHOR_BIN" --strict -v -p "$PORT" --trust-file "$TRUST_STRICT" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "echo strict-1024-ok" 2>"$STRICT_ERR")"
if [[ "$OUT_STRICT" == "strict-1024-ok" ]] && grep -q "mlkem1024nistp384-sha384" "$STRICT_ERR"; then
    pass "noshor->noshor --strict exec (mlkem1024nistp384-sha384 + ssh-mldsa87-p384)"
else
    fail "noshor->noshor --strict exec (got: $OUT_STRICT)"
fi

if run_pty_cmd "STRICT_PTY_OK" "$NOSHOR_BIN" --strict -t -p "$PORT" --trust-file "$TRUST_STRICT" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "sh -c 'tty >/dev/null && echo STRICT_PTY_OK'"; then
    pass "noshor->noshor --strict PTY"
else
    fail "noshor->noshor --strict PTY"
fi

"$NOSHOR_BIN" cp --strict -p "$PORT" --trust-file "$TRUST_STRICT" -i "$WORKDIR/keys/user_mldsa" --no-agent \
    "$WORKDIR/local_files/payload.bin" "${USER_NAME}@127.0.0.1:/strict.bin"
"$NOSHOR_BIN" cp --strict -p "$PORT" --trust-file "$TRUST_STRICT" -i "$WORKDIR/keys/user_mldsa" --no-agent \
    "${USER_NAME}@127.0.0.1:/strict.bin" "$WORKDIR/strict_down.bin"
if [[ "$(sha256sum "$WORKDIR/strict_down.bin" | awk '{print $1}')" == "$PAYLOAD_SHA" ]]; then
    pass "noshor->noshor --strict SFTP cp"
else
    fail "noshor->noshor --strict SFTP cp"
fi
stop_pid "$SRV_PID"

# ===========================================================================
# PART 2: Default OpenSSH 10.7 server set up only with `ssh-keygen -A`
# ===========================================================================
echo
echo "--- Part 2: Default OpenSSH 10.7 server set up only with ssh-keygen -A ---"
DEF_ROOT="$WORKDIR/default_ossh"
# Determine SSHDIR compiled into OpenSSH 10.7 (prefix/etc)
DEF_SSHDIR="$DEF_ROOT/$OSSH/etc"
mkdir -p "$DEF_SSHDIR"
"$OSSH_KEYGEN" -A -f "$DEF_ROOT" >/dev/null
PORT="$(alloc_port)"
cat > "$WORKDIR/sshd_default.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $DEF_SSHDIR/ssh_host_rsa_key
HostKey $DEF_SSHDIR/ssh_host_ecdsa_key
HostKey $DEF_SSHDIR/ssh_host_ed25519_key
HostKey $DEF_SSHDIR/ssh_host_mldsa44_ed25519_key
HostKey $DEF_SSHDIR/ssh_host_mldsa87_p384_key
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
PidFile $WORKDIR/sshd_default.pid
EOF
SSHD_PID="$(start_openssh_sshd "$WORKDIR/sshd_default.cfg" "$PORT" "$WORKDIR/sshd_default.log")"

# Must refuse before trusting host key (no TOFU)
UNTRUSTED_KH="$WORKDIR/untrusted.kh"
if "$NOSHOR_BIN" -p "$PORT" --trust-file "$UNTRUSTED_KH" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "echo should-fail" >/dev/null 2>"$WORKDIR/untrusted.err"; then
    fail "default ssh-keygen -A server: noshor should refuse untrusted host key"
else
    pass "default ssh-keygen -A server: noshor refuses untrusted host key (no TOFU)"
fi

# Trust and connect
FP_DEF="$(probe_sha256 "$PORT")"
"$NOSHOR_BIN" trust add --trust-file "$UNTRUSTED_KH" -p "$PORT" 127.0.0.1 --fingerprint "$FP_DEF" >/dev/null
OUT_DEF="$("$NOSHOR_BIN" -p "$PORT" --trust-file "$UNTRUSTED_KH" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "echo default-ok")"
if [[ "$OUT_DEF" == "default-ok" ]]; then
    pass "default ssh-keygen -A server: noshor connects after trusting host key"
else
    fail "default ssh-keygen -A server: noshor connect failed (got: $OUT_DEF)"
fi
stop_pid "$SSHD_PID"

# ===========================================================================
# PART 3: OpenSSH 9.9+ with P-384-only host key (classical label + --strict refusal)
# ===========================================================================
echo
echo "--- Part 3: OpenSSH 10.7 with P-384-only host key (classical label + --strict refusal) ---"
PORT="$(alloc_port)"
cat > "$WORKDIR/sshd_p384only.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORKDIR/keys/host_p384
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
PidFile $WORKDIR/sshd_p384only.pid
EOF
SSHD_PID="$(start_openssh_sshd "$WORKDIR/sshd_p384only.cfg" "$PORT" "$WORKDIR/sshd_p384only.log")"

PROBE_P384="$("$NOSHOR_BIN" probe -p "$PORT" 127.0.0.1)"
if echo "$PROBE_P384" | grep -q "ecdsa-sha2-nistp384" && echo "$PROBE_P384" | grep -qi "classical"; then
    pass "P-384-only OpenSSH 10.7: noshor probe labels host key as classical"
else
    fail "P-384-only OpenSSH 10.7: noshor probe missing classical label ($PROBE_P384)"
fi

if "$NOSHOR_BIN" probe --strict -p "$PORT" 127.0.0.1 >/dev/null 2>"$WORKDIR/p384_strict_probe.err"; then
    fail "P-384-only OpenSSH 10.7: noshor probe --strict should refuse"
else
    pass "P-384-only OpenSSH 10.7: noshor probe --strict refuses"
fi

KH_P384="$WORKDIR/kh_p384only"
FP_P384="$(probe_sha256 "$PORT")"
"$NOSHOR_BIN" trust add --trust-file "$KH_P384" -p "$PORT" 127.0.0.1 --fingerprint "$FP_P384" >/dev/null
P384_VERB="$WORKDIR/p384_verb.err"
OUT_P384="$("$NOSHOR_BIN" -v -p "$PORT" --trust-file "$KH_P384" -i "$WORKDIR/keys/user_p384" --no-agent "${USER_NAME}@127.0.0.1" "echo p384-ok" 2>"$P384_VERB")"
if [[ "$OUT_P384" == "p384-ok" ]] && grep -qi "classical" "$P384_VERB"; then
    pass "P-384-only OpenSSH 10.7: noshor -v connects and labels host key classical"
else
    fail "P-384-only OpenSSH 10.7: noshor -v connect/label failed"
fi

if "$NOSHOR_BIN" --strict -p "$PORT" --trust-file "$KH_P384" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "echo should-fail" >/dev/null 2>"$WORKDIR/p384_strict_conn.err"; then
    fail "P-384-only OpenSSH 10.7: noshor --strict should refuse"
else
    pass "P-384-only OpenSSH 10.7: noshor --strict refuses with clear error"
fi
stop_pid "$SSHD_PID"

# ===========================================================================
# PART 4: Negative / refused-algorithm tests (must fail with clear message)
# ===========================================================================
echo
echo "--- Part 4: Negative / refused-algorithm tests ---"

expect_noshor_refusal() {
    local desc="$1"
    local port="$2"
    local pattern="$3"
    local errfile="$WORKDIR/neg_$(echo "$desc" | tr ' /:@' '____').err"
    if "$NOSHOR_BIN" probe -p "$port" 127.0.0.1 >"$errfile.out" 2>"$errfile"; then
        fail "refusal [$desc]: noshor probe unexpectedly succeeded"
    else
        local combined
        combined="$(cat "$errfile.out" "$errfile")"
        if echo "$combined" | grep -Eqi "$pattern"; then
            pass "refusal [$desc]"
        else
            fail "refusal [$desc]: unexpected message: $combined"
        fi
    fi
}

# 4.1 Refused KEX algorithms
for bad_kex in curve25519-sha256 sntrup761x25519-sha512 ecdh-sha2-nistp384; do
    PORT="$(alloc_port)"
    cat > "$WORKDIR/sshd_neg_kex.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORKDIR/keys/host_mldsa
KexAlgorithms $bad_kex
Ciphers aes256-gcm@openssh.com
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
PidFile $WORKDIR/sshd_neg.pid
EOF
    SSHD_PID="$(start_openssh_sshd "$WORKDIR/sshd_neg_kex.cfg" "$PORT" "$WORKDIR/sshd_neg.log")"
    expect_noshor_refusal "refused KEX $bad_kex" "$PORT" "no shared key exchange|ML-KEM|key exchange"
    stop_pid "$SSHD_PID"
done

# 4.2 Refused host keys
for spec in "ssh-ed25519:$WORKDIR/keys/refused_ed25519" "rsa-sha2-512:$WORKDIR/keys/refused_rsa" "ecdsa-sha2-nistp256:$WORKDIR/keys/refused_p256"; do
    bad_hk="${spec%%:*}"
    hk_path="${spec#*:}"
    PORT="$(alloc_port)"
    cat > "$WORKDIR/sshd_neg_hk.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $hk_path
HostKeyAlgorithms $bad_hk
KexAlgorithms mlkem768x25519-sha256
Ciphers aes256-gcm@openssh.com
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
PidFile $WORKDIR/sshd_neg.pid
EOF
    SSHD_PID="$(start_openssh_sshd "$WORKDIR/sshd_neg_hk.cfg" "$PORT" "$WORKDIR/sshd_neg.log")"
    expect_noshor_refusal "refused host key $bad_hk" "$PORT" "host key|ssh-mldsa87-p384|ecdsa-sha2-nistp384"
    stop_pid "$SSHD_PID"
done

# 4.3 Refused ciphers (noshor client -> OpenSSH sshd)
for bad_cipher in chacha20-poly1305@openssh.com aes128-gcm@openssh.com aes256-ctr; do
    PORT="$(alloc_port)"
    cat > "$WORKDIR/sshd_neg_ciph.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORKDIR/keys/host_mldsa
KexAlgorithms mlkem768x25519-sha256
Ciphers $bad_cipher
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
PidFile $WORKDIR/sshd_neg.pid
EOF
    SSHD_PID="$(start_openssh_sshd "$WORKDIR/sshd_neg_ciph.cfg" "$PORT" "$WORKDIR/sshd_neg.log")"
    expect_noshor_refusal "refused cipher $bad_cipher" "$PORT" "cipher|aes256-gcm"
    stop_pid "$SSHD_PID"
done

# 4.4 Refused user keys + refused ciphers + password auth against noshor serve
PORT="$(alloc_port)"
SRV_PID="$(start_noshor_serve "$PORT" "$WORKDIR/noshor_neg_srv.log" --host-key "$WORKDIR/keys/host_mldsa" --authorized-keys "$WORKDIR/authorized_keys")"
OSSH_KH_NEG="$WORKDIR/ossh_kh_neg"
echo "[127.0.0.1]:${PORT} $(cat "$WORKDIR/keys/host_mldsa.pub")" > "$OSSH_KH_NEG"

for spec in "ssh-ed25519:$WORKDIR/keys/refused_ed25519" "rsa-sha2-512:$WORKDIR/keys/refused_rsa" "ecdsa-sha2-nistp256:$WORKDIR/keys/refused_p256"; do
    bad_uk="${spec%%:*}"
    uk_path="${spec#*:}"
    # OpenSSH client trying disallowed user key against noshor serve
    if "$OSSH_SSH" -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$OSSH_KH_NEG" \
        -o IdentitiesOnly=yes -o BatchMode=yes -o PubkeyAcceptedAlgorithms="$bad_uk" \
        -i "$uk_path" -p "$PORT" "${USER_NAME}@127.0.0.1" "echo fail" >/dev/null 2>"$WORKDIR/neg_uk_${bad_uk}.err"; then
        fail "refusal [refused user key $bad_uk -> noshor serve]: unexpectedly succeeded"
    else
        pass "refusal [refused user key $bad_uk -> noshor serve]"
    fi
    # noshor client refusing disallowed identity key file locally
    if "$NOSHOR_BIN" key check "$uk_path" >/dev/null 2>"$WORKDIR/neg_local_uk_${bad_uk}.err"; then
        fail "refusal [noshor key check $bad_uk]: unexpectedly succeeded"
    else
        pass "refusal [noshor key check $bad_uk]"
    fi
done

for bad_cipher in chacha20-poly1305@openssh.com aes128-gcm@openssh.com aes256-ctr; do
    if "$OSSH_SSH" -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$OSSH_KH_NEG" \
        -o IdentitiesOnly=yes -o BatchMode=yes -o Ciphers="$bad_cipher" \
        -i "$WORKDIR/keys/user_mldsa" -p "$PORT" "${USER_NAME}@127.0.0.1" "echo fail" >/dev/null 2>"$WORKDIR/neg_srv_ciph.err"; then
        fail "refusal [OpenSSH client cipher $bad_cipher -> noshor serve]: unexpectedly succeeded"
    else
        pass "refusal [OpenSSH client cipher $bad_cipher -> noshor serve]"
    fi
done

# Password auth refused by noshor serve
if "$OSSH_SSH" -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$OSSH_KH_NEG" \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no -o BatchMode=yes \
    -p "$PORT" "${USER_NAME}@127.0.0.1" "echo fail" >/dev/null 2>"$WORKDIR/neg_srv_pw.err"; then
    fail "refusal [password auth -> noshor serve]: unexpectedly succeeded"
else
    pass "refusal [password auth -> noshor serve]"
fi
stop_pid "$SRV_PID"

# Password-only OpenSSH 10.7 server refused by noshor client
PORT="$(alloc_port)"
cat > "$WORKDIR/sshd_pwonly.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORKDIR/keys/host_mldsa
KexAlgorithms mlkem768x25519-sha256
Ciphers aes256-gcm@openssh.com
PubkeyAuthentication no
PasswordAuthentication yes
KbdInteractiveAuthentication no
StrictModes no
PidFile $WORKDIR/sshd_pwonly.pid
EOF
SSHD_PID="$(start_openssh_sshd "$WORKDIR/sshd_pwonly.cfg" "$PORT" "$WORKDIR/sshd_pwonly.log")"
KH_PW="$WORKDIR/kh_pw"
FP_PW="$(probe_sha256 "$PORT")"
"$NOSHOR_BIN" trust add --trust-file "$KH_PW" -p "$PORT" 127.0.0.1 --fingerprint "$FP_PW" >/dev/null
if "$NOSHOR_BIN" -p "$PORT" --trust-file "$KH_PW" -i "$WORKDIR/keys/user_mldsa" --no-agent "${USER_NAME}@127.0.0.1" "echo fail" >/dev/null 2>"$WORKDIR/neg_client_pw.err"; then
    fail "refusal [noshor client -> password-only OpenSSH]: unexpectedly succeeded"
else
    if grep -Eqi "public.?key|auth|refused|rejected|password" "$WORKDIR/neg_client_pw.err"; then
        pass "refusal [noshor client -> password-only OpenSSH]"
    else
        fail "refusal [noshor client -> password-only OpenSSH]: unclear error: $(cat "$WORKDIR/neg_client_pw.err")"
    fi
fi
stop_pid "$SSHD_PID"

# 4.5 Legacy OpenSSH (< 9.9 / no hybrid KEX)
if [[ -x "$LEGACY_SSHD" ]]; then
    PORT="$(alloc_port)"
    cat > "$WORKDIR/sshd_legacy.cfg" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORKDIR/keys/host_p384
AuthorizedKeysFile $WORKDIR/authorized_keys
StrictModes no
UsePAM no
PidFile $WORKDIR/sshd_legacy.pid
EOF
    "$LEGACY_SSHD" -D -e -f "$WORKDIR/sshd_legacy.cfg" >"$WORKDIR/sshd_legacy.log" 2>&1 &
    LEG_PID=$!
    register_pid "$LEG_PID"
    if wait_for_port "$PORT"; then
        expect_noshor_refusal "legacy OpenSSH < 9.9 ($("$LEGACY_SSH" -V 2>&1 | awk '{print $1}'))" "$PORT" "no shared key exchange|ML-KEM|strict key exchange"
    else
        echo "  [INFO] legacy sshd could not bind (non-root restriction); testing via legacy ssh client -> noshor serve"
        PORT_L="$(alloc_port)"
        SRV_L="$(start_noshor_serve "$PORT_L" "$WORKDIR/noshor_leg.log" --host-key "$WORKDIR/keys/host_p384" --authorized-keys "$WORKDIR/authorized_keys")"
        if "$LEGACY_SSH" -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
            -i "$WORKDIR/keys/user_p384" -p "$PORT_L" "${USER_NAME}@127.0.0.1" "echo fail" >/dev/null 2>"$WORKDIR/neg_leg_cli.err"; then
            fail "refusal [legacy OpenSSH client < 9.9 -> noshor serve]: unexpectedly succeeded"
        else
            pass "refusal [legacy OpenSSH client < 9.9 -> noshor serve]"
        fi
        stop_pid "$SRV_L"
    fi
    stop_pid "$LEG_PID"
fi

echo
echo "=== Summary: $PASS_COUNT passed, $FAIL_COUNT failed ==="
if [[ "$FAIL_COUNT" -ne 0 ]]; then
    exit 1
fi
