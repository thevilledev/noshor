#!/usr/bin/env bash
# Shipped-binary SSH algorithm-name allowlist check.
#
# Builds the release `noshor` binary (unless NOSHOR_BIN is set to an existing executable),
# then verifies three independent layers:
#   1. Static binary string scan: confirms no disallowed SSH algorithm name appears
#      anywhere in the binary (explicitly distinguishing documented refusal/error-message
#      strings from offered algorithm strings, and failing on any unexpected match).
#   2. Static binary symbol scan (`readelf -sW`): confirms no symbols referencing
#      disallowed SSH/crypto algorithms exist in `.symtab` or `.dynsym`.
#   3. Live wire-level `SSH_MSG_KEXINIT` inspection of both `noshor` client (default &
#      `--strict`) and `noshor serve` (default & `--strict`): parses all 10 RFC 4253
#      name-lists sent on the wire and asserts exact match with the allowed algorithm set.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d /tmp/noshor-algcheck.XXXXXX)"
cleanup() {
    rm -rf "$TMP"
}
trap cleanup EXIT

if [[ -n "${NOSHOR_BIN:-}" ]]; then
    NOSHOR_BIN="$(python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$NOSHOR_BIN")"
    if [[ ! -x "$NOSHOR_BIN" ]]; then
        echo "ERROR: NOSHOR_BIN is not an executable file: $NOSHOR_BIN" >&2
        exit 1
    fi
else
    NOSHOR_BIN="$TMP/noshor-release-algcheck"
    echo "Building release noshor binary for algorithm allowlist check..."
    (cd "$REPO_ROOT" && blood build noshor.main -o "$NOSHOR_BIN" --release --frozen)
fi

python3 - "$NOSHOR_BIN" "$TMP" <<'PY'
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

bin_path = sys.argv[1]
tmp_dir = sys.argv[2]

ALLOWED_KEX = {"mlkem1024nistp384-sha384", "mlkem768x25519-sha256"}
ALLOWED_HOSTKEY = {"ssh-mldsa87-p384", "ecdsa-sha2-nistp384"}
ALLOWED_CIPHER = {"aes256-gcm@openssh.com"}
ALLOWED_COMP = {"none"}
ALLOWED_MAC = {"", "none"}

# Protocol signaling pseudo-algorithms (RFC 8308 / strict-kex) are NOT crypto algorithms.
ALLOWED_CLIENT_MARKERS = {"ext-info-c", "kex-strict-c", "kex-strict-c-v00@openssh.com"}
ALLOWED_SERVER_MARKERS = {"ext-info-s", "kex-strict-s", "kex-strict-s-v00@openssh.com"}

# Explicit list of disallowed SSH algorithm names (KEX, host/user keys, ciphers, MACs, compression).
DISALLOWED_ALGS = [
    # Disallowed KEX
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
    # Disallowed host/user keys
    "ssh-ed25519",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-dss",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    # Disallowed ciphers
    "chacha20-poly1305@openssh.com",
    "aes128-gcm@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "blowfish-cbc",
    "cast128-cbc",
    # Disallowed MACs
    "hmac-sha1",
    "hmac-sha1-96",
    "hmac-sha1-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-md5",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    # Disallowed compression
    "zlib@openssh.com",
    # Disallowed auth
    "keyboard-interactive",
]

# If a future diagnostic/refusal string legitimately mentions a disallowed algorithm name
# (e.g. "refused legacy algorithm ..."), it must be explicitly allowlisted here as a
# refusal/error message rather than silently ignored. Currently noshor needs ZERO such entries.
ALLOWED_REFUSAL_STRING_PATTERNS = []

# Broad regex to catch any algorithm-shaped token in binary strings (including unknown/new ones).
BROAD_ALG_RE = re.compile(
    r'(?:mlkem[0-9a-z-]+|sntrup[0-9a-z-]+|curve25519[0-9a-z@.-]+|diffie-hellman-[0-9a-z@.-]+|'
    r'ecdh-sha2-[0-9a-z-]+|ssh-mldsa[0-9a-z-]+|ssh-ed25519[0-9a-z@.-]*|ssh-rsa[0-9a-z@.-]*|'
    r'ssh-dss|rsa-sha2-[0-9]+|ecdsa-sha2-[0-9a-z-]+|sk-ssh-[0-9a-z@.-]+|sk-ecdsa-[0-9a-z@.-]+|'
    r'aes[0-9]+-(?:gcm|ctr|cbc)[0-9a-z@.-]*|chacha20-poly1305@openssh\.com|3des-cbc|arcfour[0-9]*|'
    r'hmac-sha[0-9a-z@.-]+|hmac-md5[0-9a-z@.-]*|umac-[0-9a-z@.-]+|zlib@openssh\.com)'
)

# Blood stores string slices as (ptr, len) without trailing NULs, so adjacent .rodata slices
# can concatenate in `strings` output (e.g. "mlkem1024nistp38userknownhostsfi").
# Only prefixes of our 5 allowed algorithm names are permissible when adjacent to non-NUL rodata.
ALLOWED_FULL_NAMES = ALLOWED_KEX | ALLOWED_HOSTKEY | ALLOWED_CIPHER | {"aes256-gcm", "mlkem768"}

def is_allowed_token(tok: str) -> bool:
    if tok in ALLOWED_FULL_NAMES:
        return True
    # Check if `tok` begins with a substantial prefix of an allowed algorithm name followed by
    # unrelated concatenated .rodata (NOT a disallowed algorithm suffix like nistp256/nistp521).
    for disallowed in DISALLOWED_ALGS:
        if disallowed in tok:
            return False
    for allowed in (ALLOWED_KEX | ALLOWED_HOSTKEY | ALLOWED_CIPHER):
        # e.g. "ecdsa-sha2-nistp" + "no-..." or "mlkem1024nistp38" + "userknownhosts..."
        for prefix_len in range(min(len(tok), len(allowed)), 12, -1):
            if tok.startswith(allowed[:prefix_len]):
                return True
    return False

print("=== Layer 1: Binary strings scan ===")
raw_strings = subprocess.check_output(["strings", "-n", "4", bin_path], text=True, errors="replace")
string_lines = raw_strings.splitlines()

unexpected_hits = []
refusal_hits = []

for line in string_lines:
    for alg in DISALLOWED_ALGS:
        if alg in line:
            if any(pat.search(line) for pat in ALLOWED_REFUSAL_STRING_PATTERNS):
                refusal_hits.append((alg, line[:140]))
            else:
                unexpected_hits.append((alg, line[:140]))
    for m in BROAD_ALG_RE.finditer(line):
        tok = m.group(0)
        if not is_allowed_token(tok):
            if any(pat.search(line) for pat in ALLOWED_REFUSAL_STRING_PATTERNS):
                refusal_hits.append((tok, line[:140]))
            else:
                unexpected_hits.append((tok, line[:140]))

# Verify every allowed algorithm IS present in the binary.
missing_allowed = []
for allowed in sorted(ALLOWED_KEX | ALLOWED_HOSTKEY | ALLOWED_CIPHER):
    if allowed not in raw_strings:
        missing_allowed.append(allowed)

if missing_allowed:
    print(f"FAIL: expected allowed algorithm(s) missing from binary: {missing_allowed}", file=sys.stderr)
    sys.exit(1)

if unexpected_hits:
    print("FAIL: unexpected disallowed algorithm string(s) found in binary:", file=sys.stderr)
    for tok, ctx in unexpected_hits[:20]:
        print(f"  [{tok}] {ctx}", file=sys.stderr)
    sys.exit(1)

print(f"  OK: 0 disallowed algorithm strings ({len(refusal_hits)} allowlisted refusal strings, "
      f"{len(ALLOWED_KEX | ALLOWED_HOSTKEY | ALLOWED_CIPHER)}/5 allowed algorithms present)")

print("=== Layer 2: Binary symbol scan (readelf -sW) ===")
sym_out = subprocess.check_output(["readelf", "-sW", bin_path], text=True, errors="replace")
sym_bad_re = re.compile(
    r'(ed25519|sntrup|chacha20|poly1305|rsa_sha|ssh_rsa|ssh_dss|nistp256|nistp521|'
    r'aes128|aes192|aes_cbc|aes_ctr|3des|arcfour|blowfish|cast128|'
    r'diffie_hellman|curve25519_sha256|ecdh_sha2|hmac_sha1|hmac_md5|umac|'
    r'zlib|keyboard_interactive)',
    re.IGNORECASE,
)
sym_hits = [line.strip() for line in sym_out.splitlines() if sym_bad_re.search(line)]
if sym_hits:
    print("FAIL: disallowed algorithm symbol(s) found in binary:", file=sys.stderr)
    for h in sym_hits[:20]:
        print(f"  {h}", file=sys.stderr)
    sys.exit(1)
print("  OK: 0 disallowed algorithm symbols in ELF symbol tables")

print("=== Layer 3: Live wire-level SSH_MSG_KEXINIT inspection ===")

def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)

def read_banner(sock: socket.socket) -> bytes:
    buf = bytearray()
    while not buf.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            raise EOFError("EOF during banner")
        buf.extend(ch)
        if len(buf) > 512:
            raise ValueError("banner too long")
    return bytes(buf)

def read_kexinit_lists(sock: socket.socket):
    pkt_len = struct.unpack(">I", read_exact(sock, 4))[0]
    body = read_exact(sock, pkt_len)
    pad_len = body[0]
    payload = body[1 : pkt_len - pad_len]
    if payload[0] != 20:
        raise ValueError(f"expected SSH_MSG_KEXINIT (20), got {payload[0]}")
    off = 17  # 1 byte msg type + 16 bytes cookie
    lists = []
    for _ in range(10):
        slen = struct.unpack(">I", payload[off : off + 4])[0]
        off += 4
        s = payload[off : off + slen].decode("ascii")
        off += slen
        lists.append([x for x in s.split(",") if x] if s else [])
    return {
        "kex": lists[0],
        "host_key": lists[1],
        "cipher_c2s": lists[2],
        "cipher_s2c": lists[3],
        "mac_c2s": lists[4],
        "mac_s2c": lists[5],
        "comp_c2s": lists[6],
        "comp_s2c": lists[7],
        "lang_c2s": lists[8],
        "lang_s2c": lists[9],
    }

def capture_client_kexinit(extra_args):
    captured = {}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_one():
        conn, _ = srv.accept()
        conn.settimeout(5.0)
        try:
            conn.sendall(b"SSH-2.0-algcheck\r\n")
            captured["banner"] = read_banner(conn)
            captured["kexinit"] = read_kexinit_lists(conn)
        except Exception as e:
            captured["error"] = str(e)
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=accept_one, daemon=True)
    t.start()
    subprocess.run(
        [bin_path, "probe", *extra_args, "-p", str(port), "127.0.0.1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    t.join(timeout=5)
    if "kexinit" not in captured:
        raise RuntimeError(f"failed to capture client KEXINIT: {captured}")
    return captured["kexinit"]

def capture_server_kexinit(extra_args, host_keys):
    sock_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_probe.bind(("127.0.0.1", 0))
    port = sock_probe.getsockname()[1]
    sock_probe.close()

    auth_file = host_keys[0] + ".pub"

    cmd = [bin_path, "serve", "--listen", "127.0.0.1", "--port", str(port),
           "--authorized-keys", auth_file, *extra_args]
    for hk in host_keys:
        cmd.extend(["--host-key", hk])
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        conn = None
        for _ in range(50):
            try:
                conn = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                break
            except OSError:
                time.sleep(0.05)
        if conn is None:
            raise RuntimeError("noshor serve did not bind in time")
        conn.settimeout(5.0)
        try:
            _ = read_banner(conn)
            conn.sendall(b"SSH-2.0-algcheck\r\n")
            return read_kexinit_lists(conn)
        finally:
            conn.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)

def verify_kexinit(label, ki, expected_kex, expected_hostkey, allowed_markers):
    kex_algs = [a for a in ki["kex"] if a not in allowed_markers]
    unknown_markers = [a for a in ki["kex"] if a not in expected_kex and a not in allowed_markers]
    if set(kex_algs) != expected_kex or unknown_markers:
        raise AssertionError(f"{label}: unexpected KEX list {ki['kex']} (expected {sorted(expected_kex)})")
    if set(ki["host_key"]) != expected_hostkey:
        raise AssertionError(f"{label}: unexpected host_key list {ki['host_key']} (expected {sorted(expected_hostkey)})")
    for field in ("cipher_c2s", "cipher_s2c"):
        if set(ki[field]) != ALLOWED_CIPHER:
            raise AssertionError(f"{label}: unexpected {field} {ki[field]}")
    for field in ("mac_c2s", "mac_s2c"):
        if not set(ki[field]).issubset(ALLOWED_MAC):
            raise AssertionError(f"{label}: unexpected {field} {ki[field]}")
    for field in ("comp_c2s", "comp_s2c"):
        if set(ki[field]) != ALLOWED_COMP:
            raise AssertionError(f"{label}: unexpected {field} {ki[field]}")
    print(f"  OK [{label}]: kex={ki['kex']} host_key={ki['host_key']} cipher={ki['cipher_c2s']} comp={ki['comp_c2s']}")

# Generate throwaway ML-DSA host key for server KEXINIT capture.
hk_mldsa = os.path.join(tmp_dir, "host_mldsa")
subprocess.run([bin_path, "key", "new", "-f", hk_mldsa, "-C", "algcheck"], check=True, stdout=subprocess.DEVNULL)

verify_kexinit("client default", capture_client_kexinit([]), ALLOWED_KEX, ALLOWED_HOSTKEY, ALLOWED_CLIENT_MARKERS)
verify_kexinit("client --strict", capture_client_kexinit(["--strict"]), {"mlkem1024nistp384-sha384"}, {"ssh-mldsa87-p384"}, ALLOWED_CLIENT_MARKERS)
verify_kexinit("server default", capture_server_kexinit([], [hk_mldsa]), ALLOWED_KEX, {"ssh-mldsa87-p384"}, ALLOWED_SERVER_MARKERS)
verify_kexinit("server --strict", capture_server_kexinit(["--strict"], [hk_mldsa]), {"mlkem1024nistp384-sha384"}, {"ssh-mldsa87-p384"}, ALLOWED_SERVER_MARKERS)

print("PASS: shipped noshor release binary passes all algorithm allowlist checks")
PY
