# noshor v0.1.0-rc1 Release Notes (Draft)

> **Draft release candidate.** Do not deploy to protect high-value production infrastructure without an independent review. No independent external cryptographic or security review of `noshor` or `blood-pq` has been performed yet.

## Summary

`noshor v0.1.0-rc1` is the first release candidate of `noshor`, a single-binary SSH-2.0 client, ordinary-user server, SFTP v3 copy tool, and key utility written in pure Blood `0.0.25`.

## What Works

- **Algorithm allow-list (enforced on client, server, and shipped binary):**
  - Key exchange: `mlkem1024nistp384-sha384` (preferred) and `mlkem768x25519-sha256` (RFC 10042), with strict KEX (`kex-strict-*-v00@openssh.com` / `kex-strict-*`) and RFC 8308 `SSH_MSG_EXT_INFO`.
  - Host and user keys: `ssh-mldsa87-p384` (`draft-ietf-sshm-composite-sigs-04`) and `ecdsa-sha2-nistp384` (explicitly labelled `classical`; rejected under `--strict`).
  - Cipher: `aes256-gcm@openssh.com` only (full 16-byte tag, no separate MAC). Compression: `none` only.
  - Authentication: `publickey` only (unencrypted `mode 0600` OpenSSH private keys or `ssh-agent` over `SSH_AUTH_SOCK`).
- **Client CLI:** `noshor` / `noshor connect` (interactive PTY shell, non-PTY `exec`, `~.` escape, automatic rekeying), `noshor probe` (human and `--json`), `noshor trust <add|import|list|rm>` (no TOFU), `noshor key <new|show|check>`, `noshor login`, and `noshor cp` (single-file and `-r` recursive SFTP v3 transfer).
- **Ordinary-user server (`noshor serve`):** refuses `uid == 0` / `euid == 0`, serves only the invoking user, never auto-generates host keys (`noshor serve init`), binds `127.0.0.1:2222` by default, enforces connection/unauth/auth/channel/buffer/timeout limits in a non-blocking event loop, isolates child environment variables to a 7-variable allow-list, and offers an opt-in confined SFTP v3 subsystem (`--sftp-root DIR`, disabled by default).
- **Library workspace:** sans-I/O protocol library (`core`), server runner (`server`), and shell-less interactive SSH application example (`examples/turmur`).

## Verified Interoperability and Hardening Metrics

- **Unit, property, and model tests:** `102/102` passed (`blood test --release --frozen`), `ok: 0 lint findings` (`blood lint --frozen`).
- **OpenSSH 10.7 interoperability (`scripts/interop.sh`, `docs/interop.md`):** `55/55` passed — bidirectional exec, PTY, SFTP, `ssh-agent`, and forced rekeying (`RekeyLimit 64K`, 300 KiB) across `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384`; `noshor --strict` <-> `noshor serve --strict` over `mlkem1024nistp384-sha384`; default OpenSSH 10.7 (`ssh-keygen -A`); and negative refusal of classical KEX, unsupported keys/ciphers, password auth, and OpenSSH 8.9.
- **Mutation fuzzing (`scripts/fuzz.sh`, `docs/hardening.md`):** `6,533,608` executions in `120.061 s` (`54,419 exec/s`) across 8 pre-auth and post-auth SSH/SFTP/parser targets with `0` crashes, panics, or invariant failures; ASan smoke pass (`blood test --release --asan --frozen -k "mutation fuzzing"`): `0` ASan errors.
- **Hostile-peer soak test (`scripts/soak.sh`, `docs/hardening.md`):** 180-second live run against `noshor serve` completed `791` rekeying sessions (`12,656` mid-stream `NEWKEYS`, `395.5 MiB` verified), `6,248` SFTP roundtrips (`1.53 GiB` verified), and `7,199` hostile peer connections with bounded memory (`VmRSS` `4,056 KiB` -> peak/final `5,092 KiB`, `VmHWM` `5,092 KiB`) and bounded file descriptors (peak `17`, post-drain `6`).
- **Shipped-binary algorithm allow-list check (`scripts/check_binary_algs.sh`):** `0` disallowed algorithm strings, `0` disallowed ELF symbols, and exact wire `SSH_MSG_KEXINIT` match in all 4 modes (client/server x default/`--strict`).

## Known Limits and Unproven Items

1. **No independent external audit:** Neither `noshor` nor `blood-pq` has undergone an independent third-party cryptographic or security review.
2. **No external `mlkem1024nistp384-sha384` peer tested:** OpenSSH 10.7 implements `mlkem768x25519-sha256` and `mlkem768nistp256-sha256`, not `mlkem1024nistp384-sha384`. Cross-implementation interop for `mlkem1024nistp384-sha384` is not yet verified against a second independent implementation.
3. **24-hour soak and fuzz runs not yet executed:** Only bounded runs (120 s fuzz, 180 s soak) have been run; 24-hour runs remain available via `scripts/fuzz.sh --seconds 86400` and `scripts/soak.sh --seconds 86400`.
4. **No machine-checked constant-time verification of the compiled `noshor` binary:** `blood-pq` carries prior ctgrind and BINSEC/Rel verification for its primitives, but ctgrind/BINSEC/Rel has not been run on the compiled `noshor` executable itself.
5. **No coverage-guided fuzzing yet:** `scripts/fuzz.sh` uses deterministic structure-aware PRNG mutation rather than SanitizerCoverage edge feedback.
6. **Intentional feature omissions:** No passwords/PAM, no port/agent/X11 forwarding, no SSH certificates, no `~/.ssh/config` parsing, no `root` multi-user server mode.
