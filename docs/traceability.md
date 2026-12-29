# Specification Traceability (`docs/spec.md` -> Tests)

This table maps every normative requirement ID in `docs/spec.md` §9 to the automated tests and verification scripts in this repository, and explicitly calls out any gaps.

## Traceability Matrix

### Key Exchange (`KEX`)

| Spec ID | Summary | Test(s) / Verification | Status |
| --- | --- | --- | --- |
| **KEX-1** | Offer and accept only `mlkem1024nistp384-sha384` and `mlkem768x25519-sha256` | `core/kex/kex_tests.blood` ("KEXINIT default and strict algorithm order...", "negotiation selects first client match..."); `scripts/check_binary_algs.sh`; `scripts/interop.sh` (refused KEX matrix) | Covered |
| **KEX-2** | Use message numbers 30 (`HYBRID_INIT`) and 31 (`HYBRID_REPLY`) | `core/kex/kex_tests.blood` (both fixed RFC 10042 transcript tests); `core/session/session_tests.blood` (both in-memory handshake tests); `scripts/interop.sh` | Covered |
| **KEX-3** | `C_INIT = C_PK2 \|\| C_PK1` and `S_REPLY = S_CT2 \|\| S_PK1` with exact length checks | `core/kex/kex_tests.blood` (fixed RFC 10042 transcript tests, "RFC 10042 validation rejects..."); `core/session/session_tests.blood` ("tampered ML-KEM ciphertext, host key, signature, C_INIT...") | Covered |
| **KEX-4** | Validate ML-KEM encapsulation keys per FIPS 203 §7.2 before encapsulating | `core/kex/kex_tests.blood` ("RFC 10042 validation rejects bad ML-KEM ek, compressed/invalid P-384, and all-zero X25519") | Covered |
| **KEX-5** | Uncompressed P-384 points; validate received P-384 points; reject all-zero X25519 | `core/kex/kex_tests.blood` ("RFC 10042 validation rejects bad ML-KEM ek, compressed/invalid P-384, and all-zero X25519") | Covered |
| **KEX-6** | `K = HASH(K_PQ \|\| K_CL)` as raw bytes; encode `K` as SSH `string` in `H` and KDF | `core/kex/kex_tests.blood` (both fixed RFC 10042 transcript tests matching `tools/gen_kex_transcripts.py`); `scripts/interop.sh` | Covered |
| **KEX-7** | Fresh ephemeral ML-KEM and ECDH keypairs per initial KEX and rekey | `core/session/session_tests.blood` (both in-memory handshake + rekey tests); `core/channel/channel_tests.blood` ("channel data flows seamlessly across 3 interleaved transport rekeys"); `scripts/soak.sh` (12,656 rekeys) | Covered |
| **KEX-8** | Disconnect with `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` (3) on KEX validation failure | `core/session/session_tests.blood` ("tampered ML-KEM ciphertext, host key, signature, C_INIT, and stripped KEXINIT are all refused") | Covered |
| **KEX-9** | Include `ext-info-*` and `kex-strict-*` in initial `KEXINIT` only; omit/ignore on rekey | `core/kex/kex_tests.blood` ("KEXINIT default and strict algorithm order, empty MACs, and strict KEX markers"); `core/session/session_tests.blood` (in-memory rekey tests) | Covered |
| **KEX-10** | Strict KEX matching-pair rule, seq 0 `KEXINIT`, no non-KEX pre-`NEWKEYS`, seq reset on `NEWKEYS` | `core/kex/kex_tests.blood` ("cross-paired strict KEX markers are rejected"); `core/packet/packet_tests.blood` ("packet strict KEX enforces KEXINIT at seq 0..."); `core/session/session_tests.blood` ("verify model proves all 5 Task S2 safety and deadlock-freedom properties") | Covered |
| **KEX-11** | Disconnect if any pseudo-algorithm marker is negotiated as KEX | `core/kex/kex_tests.blood` ("negotiation selects first client match and gives actionable errors on mismatch"); `core/session/session_tests.blood` | Covered |
| **KEX-12** | Rekey soft triggers (1 GiB, 1 h, `2^31` packets) and hard ceilings (2 GiB, `2^31 + 2^16`, 60 s) | `core/transport/transport_tests.blood` ("rekey tracker soft triggers, hard ceilings, and reset on NEWKEYS"); `core/session/session_tests.blood` ("RekeyTracker wired into Session: counters, soft-trigger rekey, reset on NEWKEYS, and hard stall disconnect") | Covered |

### Keys & Storage (`KEY`)

| Spec ID | Summary | Test(s) / Verification | Status |
| --- | --- | --- | --- |
| **KEY-1** | Offer and accept only `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` | `core/keyfile/keyfile_tests.blood` ("every unsupported key type is refused by name..."); `core/auth/auth_tests.blood` ("authorized_keys rejects unknown options and unsupported key types"); `scripts/interop.sh`; `scripts/check_binary_algs.sh` | Covered |
| **KEY-2** | `noshor key new` generates `ssh-mldsa87-p384` using `std.sys.Random` | `core/kex/kex_tests.blood` ("host key generation, fingerprints, sign, verify, and tamper rejection"); `scripts/interop.sh` (live `noshor key new`) | Covered |
| **KEY-3** | Encode/decode `ssh-mldsa87-p384` public key; validate `Q` on decode | `core/keyfile/keyfile_tests.blood` ("openssh private key and pub round trip...", "keyfile rejects outer/inner ssh-mldsa87-p384 pubkey mismatch..."); `core/kex/kex_tests.blood` | Covered |
| **KEY-4** | Encode/decode `ecdsa-sha2-nistp384` public key; validate `Q` on decode | `core/keyfile/keyfile_tests.blood` ("openssh private key and pub round trip...", "keyfile rejects ... tampered P-384 d/Q") | Covered |
| **KEY-5** | Unencrypted `openssh-key-v1` read/write; reject encrypted keys with clear `ssh-agent` guidance | `core/keyfile/keyfile_tests.blood` ("openssh private key and pub round trip...", "encrypted openssh private key is rejected with cipher and kdf") | Covered |
| **KEY-6** | Verify `d` in `[1, n-1]` matches `Q` and expanded ML-DSA-87 `pk` matches stored `mldsa_pk` | `core/keyfile/keyfile_tests.blood` ("tampered checkint, padding, or private key material fails KEY-6", "keyfile rejects outer/inner ssh-mldsa87-p384 pubkey mismatch and tampered P-384 d/Q") | Covered |
| **KEY-7** | Display both `SHA256:<b64>` and `SHA384:<b64>` fingerprints | `core/kex/kex_tests.blood` ("host key generation, fingerprints..."); `core/trust/trust_tests.blood` ("fingerprint matching supports SHA256 and SHA384..."); `noshor/probe_tests.blood` ("format_probe_success labels classical ECDSA honestly and includes both fingerprints") | Covered |
| **KEY-8** | Refuse unknown or mismatched host keys unconditionally; no TOFU | `core/trust/trust_tests.blood` ("trust store distinguishes Trusted, Unknown, and Changed host keys", "same-algorithm rotated host key returns Changed..."); `core/session/session_tests.blood` ("client rejecting host key closes cleanly without sending NEWKEYS", "server changing its host key during rekey is rejected..."); `scripts/interop.sh` | Covered |

### Signatures (`SIG`)

| Spec ID | Summary | Test(s) / Verification | Status |
| --- | --- | --- | --- |
| **SIG-1** | `ssh-mldsa87-p384` message representative `M'` (130 B) | `core/kex/kex_tests.blood` ("host key generation, fingerprints, sign, verify, and tamper rejection"); `scripts/interop.sh` (cross-verified with OpenSSH 10.7) | Covered |
| **SIG-2** | Sign `M'` with ML-DSA-87 (`ctx=Label`) and ECDSA-P384 (SHA-384, RFC 6979) | `core/kex/kex_tests.blood`; `scripts/interop.sh` (bidirectional signing/verifying with OpenSSH 10.7) | Covered |
| **SIG-3** | Wire signature encoding `string "ssh-mldsa87-p384" \|\| string (byte[4627] \|\| mpint r \|\| mpint s)` | `core/kex/kex_tests.blood`; `core/agent/agent_tests.blood`; `scripts/interop.sh` | Covered |
| **SIG-4** | Verify both ML-DSA-87 and ECDSA-P384; reject if either fails or trailing bytes exist | `core/kex/kex_tests.blood` ("host key generation, fingerprints, sign, verify, and tamper rejection"); `core/session/session_tests.blood` ("tampered ML-KEM ciphertext, host key, signature...") | Covered |
| **SIG-5** | `ecdsa-sha2-nistp384` SHA-384 + RFC 6979 + SSH wire encoding | `core/kex/kex_tests.blood`; `core/auth/auth_tests.blood`; `scripts/interop.sh` | Covered |
| **SIG-6** | Reject non-canonical `mpint` and `r`/`s` outside `[1, n-1]` | `core/wire/wire_tests.blood` ("wire mpint RFC 4251 section 5 examples and canonical rejection"); `core/kex/kex_tests.blood` | Covered |
| **SIG-7** | Never reuse component key material across composite and standalone keys | Design/API invariant: `noshor key new` generates fresh composite keys only; no API exports or splits component private keys | **Gap (design-only; no dedicated negative test needed, audited by code inspection)** |

### Encryption & Transport (`ENC`, `TRANS`)

| Spec ID | Summary | Test(s) / Verification | Status |
| --- | --- | --- | --- |
| **ENC-1** | Offer and accept only `aes256-gcm@openssh.com`; empty MAC list / skip MAC negotiation | `core/kex/kex_tests.blood` ("KEXINIT default and strict algorithm order, empty MACs..."); `scripts/check_binary_algs.sh`; `scripts/interop.sh` | Covered |
| **ENC-2** | Offer and accept only `none` compression | `core/kex/kex_tests.blood`; `scripts/check_binary_algs.sh` | Covered |
| **ENC-3** | 12-byte GCM IV (`fixed \|\| u64 counter`), 4-byte AAD length, full 16-byte tag | `core/seal/seal_tests.blood` ("seal published NIST SP 800-38D AES-256-GCM test cases 13 to 16", "seal rejects non-256-bit keys and non-12-byte IVs", "seal nonce counter wraps mod 2^64 and refuses before repeat") | Covered |
| **ENC-4** | Enforce `packet_length % 16 == 0`, `>= 16`, `4 <= padding <= 255`, `<= max_packet_size` | `core/packet/packet_tests.blood` ("packet round trip every payload length 0..=1100 and max 32768...", "packet refuses truncated, oversized, replayed, reordered, and dropped packets") | Covered |
| **ENC-5** | Never release plaintext before constant-time 16-byte GCM tag verification | `core/seal/seal_tests.blood` ("seal flips every single bit in length, ciphertext, and tag without releasing plaintext"); `core/packet/packet_tests.blood` ("packet changed bit in length, ciphertext, or tag closes connection and releases no plaintext") | Covered |
| **TRANS-1** | Exchange `SSH-2.0-noshor_<ver>\r\n`; reject banners > 255 B or non-SSH-2.0 | `noshor/main_tests.blood` ("noshor version formats a valid SSH-2.0 banner"); `core/transport/transport_tests.blood` ("banner format, parse, limits, pre-banner lines, and byte-boundary splits") | Covered |
| **TRANS-2** | Payloads >= 32768 B, packets up to 35000 B; hard upper caps on lengths/channels/buffers | `core/packet/packet_tests.blood` ("packet round trip every payload length 0..=1100 and max 32768..."); `core/wire/wire_tests.blood` ("wire string enforces max_len before allocation"); `core/channel/channel_tests.blood` ("channel count and per-channel/global outbound buffer limits are enforced") | Covered |
| **TRANS-3** | Send `SSH_MSG_EXT_INFO` with `server-sig-algs` after initial `NEWKEYS` when peer sent `ext-info-c` | `core/session/session_tests.blood` ("server emits SSH_MSG_EXT_INFO with server-sig-algs after initial NEWKEYS and late EXT_INFO is rejected"); `core/server/server_tests.blood` ("server emits EXT_INFO server-sig-algs in default and strict policies") | Covered |
| **TRANS-4** | Protocol state machine performs zero I/O | Enforced statically by Blood effect signatures on `core` (`core/session`, `core/server`, `core/channel`, `core/sftp` declare no `Net`/`Fs`/`Stdio` effects) | Covered (compile-time) |

### Authentication & Agent (`AUTH`, `AGENT`)

| Spec ID | Summary | Test(s) / Verification | Status |
| --- | --- | --- | --- |
| **AUTH-1** | Support only `"publickey"`; reject password, keyboard-interactive, hostbased, none | `core/auth/auth_tests.blood` ("ServerAuth gives identical failure for unknown user and wrong key and enforces limits"); `scripts/interop.sh` (password-auth refusal both directions) | Covered |
| **AUTH-2** | Accept only `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` in `USERAUTH_REQUEST` | `core/auth/auth_tests.blood` ("publickey signature is bound to session_id, user, service, and algorithm", "ServerAuth rejects classical P-384 under strict policy..."); `scripts/interop.sh` | Covered |
| **AGENT-1** | SSH agent client (`REQUEST_IDENTITIES` 11/12, `SIGN_REQUEST` 13/14) over `SSH_AUTH_SOCK` | `core/agent/agent_tests.blood` (both tests); `scripts/interop.sh` (live OpenSSH 10.7 `ssh-agent` with both key types) | Covered |
| **AGENT-2** | `flags = 0` for supported keys; ignore unsupported agent keys without failing | `core/agent/agent_tests.blood` ("agent request identities encoding and filtering of approved vs unsupported keys", "agent sign request flags=0 and response signature verification") | Covered |
| **AGENT-3** | Enforce strict message size limits on agent responses before allocating | `core/fuzz/fuzz.blood` (`aux_parsers` agent decoder fuzzing); `core/agent/agent.blood` bounded decode | **Gap (covered by fuzzing; no standalone unit test asserting exact oversized agent frame error)** |

### Security & Implementation Hygiene (`SEC`, `OPS`)

| Spec ID | Summary | Test(s) / Verification | Status |
| --- | --- | --- | --- |
| **SEC-1** | Constant-time comparisons (`std.crypto.ct_*`), no secret-dependent branches | Manual audit in `docs/hardening.md` §2; prior ctgrind + BINSEC/Rel on `blood-pq` | **Gap (no machine-checked ctgrind/BINSEC/Rel run on compiled `noshor` binary itself)** |
| **SEC-2** | Wrap secrets in `Secret`/`Secret48`, wipe on every exit path, no trap on peer input | `core/fuzz/fuzz_tests.blood` + `scripts/fuzz.sh` (6.53M executions, 0 panics/traps); `blood test --release --asan --frozen -k "mutation fuzzing"` (0 ASan errors); manual audit in `docs/hardening.md` §2 | Covered (bounded fuzzing + audit) |
| **SEC-3** | Source all randomness exclusively from `std.sys.Random`; fail closed | Enforced statically by Blood capability/effect system (`workspace.blood` grants `.Random`) | Covered (compile-time) |
| **SEC-4** | Use `std.SecureMap` for maps keyed by peer-chosen values | Code audit (`core/auth/auth.blood`, `core/server/server.blood`, `core/sftp/sftp.blood`) | Covered (code audit) |
| **SEC-5** | Sanitize control characters from all peer-supplied text before display | `core/transport/transport_tests.blood` ("sanitize_peer_text strips C0, DEL, and C1 control characters"); `core/server/server_tests.blood` ("structured log line sanitizes peer text...", "control-char username rejected before AuthCheck...") | Covered |
| **SEC-6** | Never log or print private keys, seeds, shared secrets, session keys, or plaintext | `std.crypto.Secret` / `tls.Secret48` redacted `Show` (`<REDACTED>`); manual audit in `docs/hardening.md` §2 | Covered (type-level + audit) |
| **OPS-1** | Pin Blood `v0.0.25`, commit `package.lock`, gate on `blood check/lint/test --release` | `workspace.blood`, `package.lock`, `.github/workflows/ci.yml` | Covered |

## Explicit Summary of Gaps

1. **SEC-1 (binary-level constant-time verification):** ctgrind / BINSEC/Rel has been run on `blood-pq`, not yet on the compiled `noshor` binary.
2. **AGENT-3 (unit test for oversized agent frame):** Bounded allocation is implemented and fuzzed in `core/fuzz/fuzz.blood`, but there is no dedicated unit test asserting the exact error on an oversized agent response header.
3. **SIG-7 (no component key reuse):** Enforced by API design (no key-splitting or raw component export exists); no separate runtime test.
4. **Cross-implementation `mlkem1024nistp384-sha384` interop (KEX-1..6):** Verified `noshor` <-> `noshor` and against RFC 10042 transcripts, not yet against an independent third-party SSH implementation (OpenSSH 10.7 does not implement it).
