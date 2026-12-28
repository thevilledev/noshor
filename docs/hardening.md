# Hardening & Verification Report (`noshor`)

This document records the hardening verification performed for `noshor` on Blood 0.0.25 (`x86_64-linux`), including exact commands, observed metrics, bugs/hardening changes made, and what remains unproven.

---

## 1. Mutation Fuzzing (`scripts/fuzz.sh`, `core/fuzz/fuzz.blood`)

### Targets covered (pre-auth and post-auth)

All sans-I/O protocol state machines and auxiliary parsers are fuzzed in `core/fuzz/fuzz.blood` (also exercised in `blood test` via `core/fuzz/fuzz_tests.blood` and as a standalone release harness via `tools/fuzz/main.blood` / `scripts/fuzz.sh`):

| Target | Protocol phase | State machine / entry points |
|---|---|---|
| `client_session` | Pre-auth + KEX + rekey | `core.session.Session` (client) fed mutated server handshake wire transcripts and random hostile bytes |
| `server_session` | Pre-auth + KEX + rekey | `core.session.Session` (server) fed mutated client handshake wire transcripts and random hostile bytes |
| `server_connection` | Pre-auth + auth | `core.server.ServerConnection` fed mutated client transcripts; asserts **unauthenticated connections never emit post-auth channel/global events** |
| `postauth_encrypted` | Post-auth encrypted | Full in-memory client+server handshake + public-key authentication (`ServerConnection.decide_auth`), then feeds mutated encrypted payloads (`SSH_MSG_CHANNEL_*`, `SSH_MSG_GLOBAL_REQUEST`, random bytes) into both encrypted sides |
| `channel_manager` | Post-auth channels | `core.channel.ChannelManager` fed mutated `CHANNEL_OPEN`, `CHANNEL_DATA`, `CHANNEL_WINDOW_ADJUST`, `CHANNEL_REQUEST`, `CHANNEL_EOF`, `CHANNEL_CLOSE` payloads |
| `sftp_client` | Post-auth SFTP | `core.sftp.SftpClient` fed mutated SFTP v3 server responses (`VERSION`, `STATUS`, `HANDLE`, `DATA`, `NAME`, `ATTRS`) and random frames |
| `sftp_server` | Post-auth SFTP | `core.sftp.SftpServer` fed mutated SFTP v3 client requests (`INIT`, `OPEN`, `READ`, `WRITE`, `STAT`, `READDIR`, `MKDIR`, `REMOVE`, `RENAME`, `CLOSE`) and random frames |
| `aux_parsers` | Pre-auth & local files | `KexInit` parser, `userauth` request/response decoders, OpenSSH private-key PEM parser, `authorized_keys` / public-key parser, `ssh-agent` response decoder, `BannerReader`, and config parser |

### Seed corpus & mutation operators

- **Valid corpus** (generated deterministically in memory from real protocol encoders and an in-memory client/server handshake):
  - Client and server handshake wire chunks (banner + `KEXINIT` + hybrid KEX + `NEWKEYS`).
  - Channel messages, SFTP v3 request and response frames, `KEXINIT` payloads, `userauth` payloads, OpenSSH private-key PEM, public-key lines, and `ssh-agent` responses.
- **Mutation operators**: single-bit flips, random byte replacement, boundary values (`0x00`, `0x01`, `0x7f`, `0x80`, `0xfe`, `0xff`), big-endian `u32` length/window/channel-ID corruption, truncation, slice deletion, random byte insertion, contiguous span overwrite, SSH/SFTP message-type byte overwrite, and pure random hostile buffers.

### Observed bounded run

Command:

```sh
scripts/fuzz.sh --seconds 120 --batch 500
```

Observed output (`--release --frozen`, `seed=6840346601621575288`):

| Metric | Observed value |
|---|---:|
| Wall-clock duration | `120.061 s` (120,061 ms) |
| Batches completed | `1,005` |
| Total executions | `6,533,608` |
| Throughput | `54,419 exec/s` |
| Crashes / panics / invariant failures | `0` |
| `client_session` | `502,500` |
| `server_session` | `502,500` |
| `server_connection` | `502,500` |
| `postauth_encrypted` | `1,108` |
| `channel_manager` | `1,005,000` |
| `sftp_client` | `1,005,000` |
| `sftp_server` | `1,005,000` |
| `aux_parsers` | `2,010,000` |

AddressSanitizer check on the fuzz smoke test (`blood test --release --asan --frozen -k "mutation fuzzing"`): **passed (1/1, 0 ASan errors)**.

For an extended 24-hour soak, run:

```sh
scripts/fuzz.sh --seconds 86400 --batch 500
```

*(Note: only the 120-second run above was executed in this task; a 24-hour soak has NOT been run.)*

---

## 2. Constant-Time Audit

### Cryptographic primitive layer (`blood-pq` & Blood `std.crypto`)

- `noshor` delegates all post-quantum and classical primitives to `thevilledev/blood-pq` (`mlkem`, `p384`, `composite`) and Blood 0.0.25 `std.crypto` (AES-256-GCM, SHA-256/SHA-384, X25519, `Secret`, `ct_eq`).
- `blood-pq` carries prior **ctgrind** and **BINSEC/Rel** constant-time verification for its ML-KEM, ML-DSA, and P-384 primitives (verified in the `blood-pq` repository).

### `noshor` secret-bearing paths audited

Every secret-bearing module in `noshor` was inspected manually:

| Module | Secret material | Protections verified |
|---|---|---|
| `core/seal/seal.blood` | AES-256-GCM keys, IVs, cipher state | Linear secret-bearing state; explicit `.wipe()`; packet-count invocation limit (`2^28`) enforces rekeying; AEAD tag verification delegated to `std.crypto` |
| `core/kex/hybrid.blood` | Ephemeral ML-KEM decapsulation keys, X25519 & P-384 private keys, `K_PQ`, `K_CL`, combined `SharedSecret`, derived `SessionKeys` | `std.crypto.Secret`, linear types with mandatory `.wipe()`, `defer { std.mem.volatile_zero(mut ...) }` on all temporary secret buffers and hash states, X25519 all-zero/low-order point rejection |
| `core/keyfile/keyfile.blood` | OpenSSH private-key PEM, decrypted key material, checkints | `std.crypto.Secret`, `std.mem.volatile_zero` on intermediate buffers, explicit `.wipe()`, redacted `Show` |
| `core/session/session.blood` | Session keys, active & pending `CipherPair`, handshake secrets, host-key verification | Explicit `.wipe()` on rekey, error, and close; `std.crypto.ct_eq` for host-key blob comparison |
| `core/trust/trust.blood` | Host-key fingerprint & blob matching | `std.crypto.ct_eq` for host-key matching |
| `core/auth/auth.blood` | Public-key authentication, `authorized_keys` matching | Unknown user and wrong key follow the same `SSH_MSG_USERAUTH_FAILURE` path; **hardened in S7**: switched `core/auth/auth.blood:806` key-blob comparison from `==` to `std.crypto.ct_eq` to match `noshor/serve_cmd.blood` |
| `noshor/{serve,key,auth,connect,cp}_cmd.blood` | Loaded private keys, host keys, sessions | Explicit `.wipe()` via `defer` on all loaded private keys and sessions; `std.crypto.ct_eq` in `serve_cmd.blood` |

### What IS and IS NOT covered

- **Covered**:
  - Manual source audit of all secret-bearing paths in `noshor` (`core/` and `noshor/`).
  - Verification that secret buffers use `std.crypto.Secret` / linear types + `std.mem.volatile_zero` + `defer .wipe()`, and that key/fingerprint comparisons use `std.crypto.ct_eq`.
  - Prior ctgrind / BINSEC/Rel constant-time verification of `blood-pq` primitives.
  - ASan run of the fuzz smoke test (`blood test --release --asan --frozen -k "mutation fuzzing"`).
- **NOT covered (remains unproven)**:
  - **No machine-checked constant-time verification (ctgrind / Valgrind taint / BINSEC/Rel / dudect) was run on the compiled `noshor` binary itself** — Blood 0.0.25 does not ship a built-in constant-time verifier, and LLVM/Clang `-O3` codegen on `noshor`'s glue code (e.g. packet framing, `keyfile` PEM/base64 decoding, `auth` username lookup map) has not been formally verified for absence of compiler-introduced secret-dependent branches or cache timing leaks.
  - Username lookup in `core/auth/auth.blood` uses a hash map (`sa.users.get_view_str(username)`) before key comparison, which is standard for SSH servers but is not constant-time in the username itself.

---

## 3. Soak & Bounded-Memory Test Under Hostile Peers (`scripts/soak.sh`)

### Workload

`scripts/soak.sh` runs `noshor serve` (`--max-connections 32 --max-unauth 8 --handshake-timeout 3 --auth-timeout 5 --idle-timeout 30`) under three concurrent workers while sampling `/proc/<pid>/status` (`VmRSS`, `VmHWM`) and `/proc/<pid>/fd` every 2 seconds:

1. **Continuous rekeying transfers**: OpenSSH 10.7 `ssh -o RekeyLimit=64K` streaming 512 KiB random payloads into `sha256sum` over `mlkem768x25519-sha256` + `aes256-gcm@openssh.com`, counting every completed mid-stream `SSH2_MSG_NEWKEYS`.
2. **Continuous SFTP transfers**: `noshor cp` uploading and downloading 128 KiB random files over `mlkem1024nistp384-sha384` + `ssh-mldsa87-p384` with SHA-256 verification on every roundtrip.
3. **Concurrent hostile peers** (5 parallel threads): half-open silent sockets, slow-drip byte-by-byte banners, random malformed garbage, oversized packet-length headers (`0xffffffff`), and legacy `SSH-1.99` banners.

### Observed 3-minute live run

Command:

```sh
NOSHOR_BIN=/tmp/noshor-bin scripts/soak.sh --seconds 180
```

Observed output:

| Metric | Observed value |
|---|---:|
| Active load duration (total elapsed incl. drain) | `180 s` (`187 s`) |
| RSS samples collected (every 2s) | `91` |
| Initial `VmRSS` | `4,056 KiB` (~3.96 MiB) |
| Peak `VmRSS` | `5,092 KiB` (~4.97 MiB) |
| Final `VmRSS` (post-drain) | `5,092 KiB` (~4.97 MiB) |
| Kernel `VmHWM` | `5,092 KiB` (~4.97 MiB) |
| Peak open FDs | `17` |
| Final open FDs (post-drain) | `6` |
| Rekeying sessions (OpenSSH 10.7 -> `noshor serve`) | `791` (`0` failures) |
| Mid-stream rekeys completed (`SSH2_MSG_NEWKEYS`) | `12,656` |
| Rekeying payload verified (SHA-256) | `414,711,808 bytes` (~395.5 MiB) |
| SFTP upload+download roundtrips (`noshor cp`) | `6,248` (`0` failures) |
| SFTP payload verified (SHA-256) | `1,637,875,712 bytes` (~1.53 GiB) |
| Hostile connections handled | `7,199` total (`122` half-open, `61` slow-drip, `2,338` malformed garbage, `2,400` oversized headers, `2,278` bad banners) |
| Post-soak authenticated exec health check | `ok` |

---

## 4. Shipped-Binary Algorithm Allowlist Check (`scripts/check_binary_algs.sh`)

Wired into `.github/workflows/ci.yml` (`Check shipped-binary algorithm allowlist`) and runnable locally via:

```sh
scripts/check_binary_algs.sh
```

It verifies the compiled release `noshor` binary across three layers:

1. **Binary string scan (`strings -n 4`)**: checks against 50+ disallowed SSH KEX, host/user key, cipher, MAC, compression, and auth algorithm names plus a broad algorithm-token regex. Explicitly separates any allowlisted refusal/error-message strings from offered algorithm names.
   - **Observed**: `0` disallowed algorithm strings (`0` allowlisted refusal strings needed), `5/5` allowed algorithms present.
2. **Binary ELF symbol scan (`readelf -sW`)**: confirms `0` disallowed algorithm symbols in `.symtab`/`.dynsym`.
   - **Observed**: `0` disallowed algorithm symbols.
3. **Live wire-level `SSH_MSG_KEXINIT` capture** (client default, client `--strict`, server default, server `--strict`): parses all 10 RFC 4253 name-lists emitted on the wire and asserts exact equality with the allowed algorithm policy.
   - **Observed**: all 4 modes matched the exact allowlist and exited `0`.

---

## 5. Summary of Bugs Found & Hardening Changes

- **Hardening fix (`core/auth/auth.blood:806`)**: replaced direct slice equality (`user_keys[i].key.blob == pk.blob`) with `std.crypto.ct_eq(user_keys[i].key.blob.view_of(), pk.blob.view_of())` for consistency with `noshor/serve_cmd.blood` and `core/session/session.blood`.
- **Protocol / state-machine bugs found by interop, fuzzing, or soak**: **none** (`0` interop failures across 55 checks, `0` crashes/panics/invariant failures across 6,533,608 fuzz executions, `0` failures across 791 rekeying sessions / 12,656 rekeys / 6,248 SFTP roundtrips / 7,199 hostile peers).

## 6. What Remains Unproven

1. **Independent `mlkem1024nistp384-sha384` peer**: OpenSSH 10.7 does not implement `mlkem1024nistp384-sha384`; it was verified between `noshor` client and `noshor` server only (see `docs/interop.md`).
2. **24-hour fuzz & soak runs**: bounded runs of 120s (6,533,608 fuzz executions) and 180s (12,656 rekeys, 7,199 hostile peers) were executed; multi-hour/24-hour runs remain available via `scripts/fuzz.sh --seconds 86400` and `scripts/soak.sh --seconds 86400`.
3. **Machine-checked constant-time verification of the compiled `noshor` binary**: ctgrind/BINSEC/Rel was run previously on `blood-pq`, not on the compiled `noshor` executable itself.
4. **Coverage-guided (AFL/libFuzzer-style) instrumentation**: `scripts/fuzz.sh` uses structure-aware deterministic PRNG mutation rather than LLVM SanitizerCoverage edge feedback.
