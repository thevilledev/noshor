# Security Policy and Threat Model

> **Review status:** No independent external cryptographic or security review of `noshor` or `blood-pq` has been performed yet. Do not deploy this software to protect high-value production infrastructure without an independent audit.

> **Not a drop-in replacement for OpenSSH `sshd`:** `noshor serve` is **not** a drop-in replacement for OpenSSH `sshd`. It refuses to start as `root` (`uid == 0` or `euid == 0`), does **not** switch users, serves **only** the invoking ordinary user, disables SFTP by default (opt-in confined `--sftp-root DIR`), and intentionally omits PAM, password authentication, keyboard-interactive authentication, port forwarding, agent forwarding, X11 forwarding, and `~/.ssh/config` or `/etc/ssh/sshd_config` parsing.

---

## 1. Threat Model

`noshor` is designed against the following adversaries:

1. **Active network attacker (MITM / protocol manipulation):** Can observe, delay, reorder, inject, truncate, or corrupt every byte on the wire before and after key exchange.
2. **Harvest-now, decrypt-later (HNDL) quantum adversary:** Records key-exchange transcripts today to break classical-only Diffie-Hellman later. Every permitted key exchange in `noshor` is a hybrid post-quantum + classical construction.
3. **Hostile peer / DoS attacker:** Sends oversized packets, malformed wire fields, half-open TCP connections, slowloris reads/writes, pre-authentication channel messages, hash-collision keys, or terminal escape sequences in peer-controlled strings (banners, usernames, request types, errors).
4. **Accidental downgrade or implicit trust:** Misconfigured clients, servers, or key files that would otherwise negotiate weak algorithms, silently generate host keys, or trust an unknown host key on first use (TOFU).

### Out of scope

- Compromise of the local operating system kernel, the invoking user's account, or hardware side channels (e.g. power/EM analysis).
- Multi-user privilege separation or `root`-owned system SSH daemons (use OpenSSH `sshd` for multi-user system administration).

---

## 2. Algorithm Policy (Complete Allow-List)

Everything not listed below is unconditionally refused.

| Category | Allowed (default) | Allowed (`--strict`) | Security Class |
| --- | --- | --- | --- |
| Key exchange | `mlkem1024nistp384-sha384`, `mlkem768x25519-sha256` | `mlkem1024nistp384-sha384` | Hybrid post-quantum |
| Host & user keys | `ssh-mldsa87-p384`, `ecdsa-sha2-nistp384` | `ssh-mldsa87-p384` | Hybrid PQ / Classical (labeled explicitly) |
| Cipher (AEAD) | `aes256-gcm@openssh.com` (no separate MAC) | `aes256-gcm@openssh.com` | AEAD |
| Compression | `none` | `none` | None |
| User authentication | Public key only (`publickey`) | Public key only (`ssh-mldsa87-p384`) | Asymmetric signature |

- **Strict KEX (`kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com`):** Enforced to mitigate Terrapin-class prefix-truncation attacks; sequence numbers reset on initial `NEWKEYS` and unexpected packets during initial KEX cause immediate disconnect.
- **Extension negotiation (`SSH_MSG_EXT_INFO`, RFC 8308):** Sent immediately after initial `NEWKEYS` when the client advertises `ext-info-c`, advertising `server-sig-algs` as `ssh-mldsa87-p384,ecdsa-sha2-nistp384` (default) or `ssh-mldsa87-p384` (`--strict`).
- **No TOFU:** The client never trusts an unknown host key unless the user has explicitly added it to the trust store first.

---

## 3. Server Security Architecture (`core.server`, `server`, `noshor serve`)

- **Deny-by-default library API (`core.server`):** Every `AuthCheck`, `GlobalRequest`, `ChannelOpen`, `PtyReq`, `Shell`, `Exec`, `Subsystem`, and unknown channel request is automatically denied unless the application explicitly approves it before the next flush/feed.
- **Pre-authentication isolation:** All RFC 4254 global and channel messages (message types `80..100`) are rejected with immediate `SSH_MSG_DISCONNECT` before authentication completes (`SSH_MSG_USERAUTH_SUCCESS`).
- **No user enumeration:** `noshor serve` serves only the invoking ordinary user and returns identical `SSH_MSG_USERAUTH_FAILURE` responses for unknown usernames and wrong keys.
- **No silent host-key generation:** `noshor serve` refuses to start if its host key file does not exist and prints the explicit command to create one (`noshor key new -f PATH` or `noshor serve init --host-key PATH`). Private key files must be mode `0600`.
- **Loopback default:** `noshor serve` binds `127.0.0.1:2222` by default unless explicitly configured with `--listen` / `--bind`.
- **Non-blocking DoS controls (`server.ServerLoop`):** Single non-blocking `Poller` event loop enforcing configurable limits on total concurrent connections, unauthenticated concurrent connections, handshake timeout, auth timeout, auth attempts, open channels per connection, per-connection outbound buffer cap, and idle timeout. Slow or half-open connections cannot block other clients.
- **PTY, pipe & environment isolation:** Interactive shells and PTY `exec` sessions run via Blood's official `pty` package; non-PTY `exec` commands run via non-blocking stdin/stdout/stderr pipes (`std.sys.spawn_io`) with separate stderr forwarding over `SSH_MSG_CHANNEL_EXTENDED_DATA` and clean stdin EOF propagation. Both paths use an explicit 7-variable environment allow-list (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `LANG`) so parent environment variables and secrets are never leaked. Child processes and their process groups/sessions are terminated and reaped when channels or connections close.
- **Application servers without shells:** Library consumers (such as `examples/turmur`) can serve interactive terminal applications over SSH without declaring `.Process` capability or spawning any shell.

---

## 4. Implementation & Cryptographic Hygiene

- **Pure Blood 0.0.25:** All SSH protocol logic and post-quantum/classical cryptography live in Pure Blood (`noshor` and `thevilledev/blood-pq`). No third-party Blood SSH or crypto packages are used; the only C code is inside Blood's official `pkg/pty` package for OS pseudo-terminal syscalls.
- **Constant-time operations & secret wiping:** Secret comparisons use `std.crypto.ct_*`; secrets live in `std.crypto.Secret` or linear types wiped via `std.mem.volatile_zero` on every exit path.
- **Fail-closed randomness:** Any RNG failure aborts the handshake/operation immediately.
- **Hostile input & log hygiene:** Peer lengths are validated before allocation or slicing; peer-controlled keys in maps use `std.SecureMap`; all peer text is sanitized with `core.transport.sanitize_peer_text` before logging or printing; private keys, seeds, shared secrets, session keys, and session plaintext are never logged.

---

## 5. Reporting Security Issues

If you discover a security vulnerability in `noshor` or `blood-pq`, please report it privately to the repository maintainer (`thevilledev`) rather than opening a public issue with exploit details.
