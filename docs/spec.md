# noshor Technical Specification (Task P0 Lock)

> Status: P0 specification lock against primary sources and OpenSSH 10.7 (`V_10_7_P1`).
> Note: No independent cryptographic or security review has been done.

---

## 1. Confirmation of Fixed Technical Decisions

Each row from the plan's "Fixed technical decisions" was checked against the primary specifications and OpenSSH 10.7 (`V_10_7_P1`, commit `5e40d7ea`).

| # | Topic | Plan Decision | Primary Source & Section | Short Quote | Verdict | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Hybrid key exchange | RFC 10042. Messages 30 and 31. Post-quantum part first, then classical part | RFC 10042 §2.1, §2.2 | `C_INIT = C_PK2 \|\| C_PK1` (C_PK2 = PQ KEM pk, C_PK1 = classical pk); `S_REPLY = S_CT2 \|\| S_PK1`; `SSH_MSG_KEX_HYBRID_INIT 30`, `SSH_MSG_KEX_HYBRID_REPLY 31` | **Confirmed** | Matches OpenSSH 10.7 `kexmlkem768x25519.c` and `kexgen.c`. |
| 2 | Shared secret | `K = HASH(K_PQ, then K_CL)`, encoded as SSH `string`, **not** `mpint` | RFC 10042 §2.4, §2.5 | `K = HASH(K_PQ \|\| K_CL)`; "K_PQ and K_CL ... are encoded as fixed-length byte arrays, not as integers"; "K is encoded as a string ... and is then fed along with other data in H" | **Confirmed** | `K_PQ` is 32B; `K_CL` is 32B (X25519) or 48B big-endian (P-384). `K` is encoded as `string` in both `H` and RFC 4253 §7.2 key derivation. |
| 3 | Hash | SHA-384 for `mlkem1024nistp384-sha384`, SHA-256 for `mlkem768x25519-sha256` | RFC 10042 §2.3.2, §2.3.3 | §2.3.2: "The HASH function used in the key exchange [RFC4253] is SHA-384"; §2.3.3: "...is SHA-256" | **Confirmed** | Note: OpenSSH 10.7 implements `mlkem768x25519-sha256` and `mlkem768nistp256-sha256`, **not** `mlkem1024nistp384-sha384` (see §2). |
| 4 | P-384 points | Send uncompressed. Validate every received point | RFC 5656 §3.1, §4; RFC 10042 §2.1, §2.3.2 | RFC 5656 §4: "point compression MAY be used" / "If a key fails validation, the key exchange MUST fail." | **Confirmed (with interop note)** | Sending uncompressed (`0x04 \|\| X \|\| Y`, 97B) is valid and matches OpenSSH (`sshbuf_put_ec_pkey`). RFC 5656 & RFC 10042 allow peers to send compressed points (`0x02`/`0x03`, 49B); `noshor` rejecting compressed points is a policy choice (see Open Question Q2). |
| 5 | `ssh-mldsa87-p384` | `draft-ietf-sshm-composite-sigs`. Label `COMPSIG-MLDSA87-ECDSA-P384-SHA512`. SHA-512 pre-hash, then ML-DSA-87 with label as context, and ECDSA with SHA-384. **Both** parts must verify | `draft-ietf-sshm-composite-sigs-04` §4.2.1–4.2.2.4; RFC 10073 §5.2 | `M' = Prefix \|\| Label \|\| len(ctx) \|\| ctx \|\| SHA512(M)`; `ML-DSA-87.Sign(mldsa_sk, M', ctx=Label)`; `ECDSA-P384.Sign(ecdsa_sk, M')` with SHA-384 + RFC 6979; "Both ML-DSA and Elliptic Curve verification operations MUST return success" | **Confirmed (use `-04`, not `-00`)** | `-00` had a wrong ML-DSA-87 signature size (`byte[4896]`); `-04` fixes it to `byte[4627]` and explicitly mandates SHA-384 + RFC 6979. `ctx` MUST be empty (`len(ctx) = 0x00`). |
| 6 | Cipher | `aes256-gcm@openssh.com`, full 16-byte tag | RFC 5647 §6.2, §6.3; `draft-miller-sshm-aes-gcm-01` §2, §2.2; OpenSSH `PROTOCOL` §1.6 | RFC 5647 §6.3: "All implementations of AES-GCM secure shell MUST use the full 16-octet Authentication Tag"; `draft-miller-sshm-aes-gcm-01` §2: listed in `encryption_algorithms` only, skip MAC negotiation | **Confirmed** | Wire name MUST be `aes256-gcm@openssh.com` (OpenSSH 10.7 does not list bare `aes256-gcm` in `ssh -Q cipher`). |
| 7 | User login | Public key only. No passwords | RFC 4252 §5, §7 | RFC 4252 §5: server chooses which authentication methods to accept | **Silent (project policy)** | Standards allow servers/clients to restrict auth methods; OpenSSH `sshd` defaults to `PasswordAuthentication yes`, so disabling passwords is a `noshor` policy decision. |
| 8 | Unknown host key | Refuse. No "continue connecting?" prompt | RFC 4251 §4.1, §9.3.4 | RFC 4251 §4.1: verifying host key against local database is required to prevent MITM | **Silent (project policy)** | OpenSSH `ssh -G` defaults to `stricthostkeychecking ask`; refusing unknown host keys unconditionally (equivalent to `StrictHostKeyChecking=yes`) is a `noshor` policy decision. |
| 9 | Fingerprints | Show SHA-256 (for OpenSSH comparison) and SHA-384 | RFC 4255; OpenSSH `sshkey.c` / `ssh -G` | OpenSSH `ssh -G` / `sshd -T`: `FingerprintHash SHA256` (unpadded base64 of `SHA256(pub_blob)` prefixed with `SHA256:`) | **Silent (project policy)** | OpenSSH supports `SHA256` (default) and `MD5` only; showing `SHA256:<b64>` (matching OpenSSH) alongside `SHA384:<b64>` is a `noshor` policy decision. |
| 10 | Private key files | Read/write OpenSSH format without passphrase; passphrase-protected keys via `ssh-agent` | OpenSSH `PROTOCOL.key` §1, §3, §5 | `PROTOCOL.key` §5: `cipher "none"`, `kdf "none"`, `kdfoptions ""`; §2: encrypted keys use `bcrypt` | **Confirmed** | Blood v0.0.25 `std.crypto` has `argon2`, `pbkdf2`, `scrypt` — no `bcrypt`. Unencrypted `openssh-key-v1` + `ssh-agent` (`RFC 9987`) is sound. |
| 11 | New keys | `noshor key new` makes `ssh-mldsa87-p384` | — | — | **Silent (project policy)** | Aligns with `noshor`'s post-quantum-first key policy. |
| 12 | Randomness | `std.sys.Random` only | RFC 10042 §5; FIPS 203 §3.3; Blood v0.0.25 `std.sys.Random` | RFC 10042 §5: "depend on the availability and proper use of cryptographically secure random data" | **Confirmed (Blood policy)** | Blood's `std.sys.Random` is the sole approved CSPRNG effect; fail closed on error. |

---

## 2. OpenSSH 10.7 (`V_10_7_P1`) Build & Empirical Verification

Built from `https://github.com/openssh/openssh-portable` tag `V_10_7_P1` (commit `5e40d7ea67ed844661e51539d169c20f6c8cfc07`; note `version.h` defines `SSH_VERSION "OpenSSH_10.7"` and `SSH_PORTABLE "p2"`, so `ssh -V` prints `OpenSSH_10.7p2, OpenSSL 3.0.2 15 Mar 2022`).

### 2.1 `ssh -Q` Algorithm Queries

- **`ssh -Q kex`** (16 algorithms):
  `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group-exchange-sha256`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `mlkem768nistp256-sha256`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, **`mlkem768x25519-sha256`**.
  - **Critical finding:** OpenSSH 10.7 does **NOT** implement `mlkem1024nistp384-sha384`. `noshor` <-> OpenSSH 10.7 interop uses `mlkem768x25519-sha256`.
- **`ssh -Q key`** (20 algorithms): includes **`ssh-mldsa87-p384`**, `ssh-mldsa87-p384-cert`, `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert`, **`ecdsa-sha2-nistp384`**, `ecdsa-sha2-nistp384-cert-v01@openssh.com`, plus Ed25519, P-256, P-521, SK, RSA.
- **`ssh -Q sig`** (14 algorithms): includes **`ssh-mldsa87-p384`**, `ssh-mldsa44-ed25519`, **`ecdsa-sha2-nistp384`**, plus Ed25519, P-256, P-521, SK, RSA.
- **`ssh -Q cipher`** (10 algorithms): `3des-cbc`, `aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `aes128-ctr`, `aes192-ctr`, `aes256-ctr`, `aes128-gcm@openssh.com`, **`aes256-gcm@openssh.com`**, `chacha20-poly1305@openssh.com`. (Bare `aes256-gcm` is not supported.)

### 2.2 Defaults from `ssh -G -F /dev/null example.invalid` and `sshd -T -f /dev/null`

| Option | `ssh -G` default | `sshd -T` default |
| --- | --- | --- |
| `KexAlgorithms` | `mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256` | `mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256` |
| `HostKeyAlgorithms` / `PubkeyAcceptedAlgorithms` | Starts with `ssh-mldsa44-ed25519-cert,ssh-mldsa87-p384-cert,...,ssh-mldsa44-ed25519,ssh-mldsa87-p384,ecdsa-sha2-nistp384,...` | Same order |
| `Ciphers` | `chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr` | Same |
| `Macs` | `umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1` | Same |
| `Compression` | `no` | `yes` (delayed zlib; `noshor` offers `none` only) |
| `RekeyLimit` | `0 0` (uses cipher hard limit) | `0 0` (uses cipher hard limit) |
| `FingerprintHash` | `SHA256` | `SHA256` |
| `IdentityFile` | `~/.ssh/id_mldsa44_ed25519`, `~/.ssh/id_mldsa87_p384`, ... | — |
| `HostKey` (default paths) | — | `ssh_host_rsa_key`, `ssh_host_ecdsa_key`, `ssh_host_ed25519_key`, `ssh_host_mldsa44_ed25519_key`, **`ssh_host_mldsa87_p384_key`** |

### 2.3 `ssh-keygen -A` and Zero-Config `sshd` Loading

- Running `ssh-keygen -A` against temp `SSHDIR` (`/tmp/openssh-10.7-install/etc`) generated 5 host key pairs: `RSA`, `ECDSA`, `ED25519`, `MLDSA44-ED25519`, and **`MLDSA87-P384`** (`ssh_host_mldsa87_p384_key` 7649B, `ssh_host_mldsa87_p384_key.pub` 3659B).
- Running `sshd -t -d -f /dev/null` (zero configuration) loaded all 5 host keys, printing:
  `debug1: private host key #4: ssh-mldsa87-p384 SHA256:<fingerprint>`.
- **Confirmed:** `ssh-keygen -A` creates an `ssh-mldsa87-p384` host key and `sshd` loads it with no configuration.

---

## 3. Exact Wire & On-Disk Byte Layouts

All SSH types (`byte`, `uint32`, `string`, `mpint`) follow RFC 4251 §5 (big-endian; `string` is `uint32 len || byte[len]`; `mpint` is `uint32 len || two's-complement minimal big-endian`, with a leading `0x00` byte iff MSB of positive value has bit 7 set).

### 3.1 Hybrid Key Exchange Messages (RFC 10042 §2.1–2.5)

#### `SSH_MSG_KEX_HYBRID_INIT` (message type `30` = `0x1e`)

```
byte      30 (SSH_MSG_KEX_HYBRID_INIT)    [1 byte]
string    C_INIT                          [4 + len(C_INIT) bytes]
```

| Method | `C_PK2` (ML-KEM ek) | `C_PK1` (Classical pk) | `len(C_INIT)` | Total payload |
| --- | --- | --- | --- | --- |
| `mlkem1024nistp384-sha384` | ML-KEM-1024 `ek`: `byte[1568]` | P-384 uncompressed `0x04 \|\| X \|\| Y`: `byte[97]` | **1665 bytes** (`0x00000681`) | **1670 bytes** |
| `mlkem768x25519-sha256` | ML-KEM-768 `ek`: `byte[1184]` | X25519 `u`-coordinate: `byte[32]` | **1216 bytes** (`0x000004c0`) | **1221 bytes** |

*Note:* `C_PK2` and `C_PK1` are raw concatenated bytes inside the single SSH `string C_INIT` — there are **no** inner length prefixes.

#### `SSH_MSG_KEX_HYBRID_REPLY` (message type `31` = `0x1f`)

```
byte      31 (SSH_MSG_KEX_HYBRID_REPLY)   [1 byte]
string    K_S (server host public key)    [4 + len(K_S) bytes]
string    S_REPLY                         [4 + len(S_REPLY) bytes]
string    sig_H (signature over H)        [4 + len(sig_H) bytes]
```

| Method | `S_CT2` (ML-KEM ct) | `S_PK1` (Classical pk) | `len(S_REPLY)` |
| --- | --- | --- | --- |
| `mlkem1024nistp384-sha384` | ML-KEM-1024 `ct`: `byte[1568]` | P-384 uncompressed `0x04 \|\| X \|\| Y`: `byte[97]` | **1665 bytes** (`0x00000681`) |
| `mlkem768x25519-sha256` | ML-KEM-768 `ct`: `byte[1088]` | X25519 `u`-coordinate: `byte[32]` | **1120 bytes** (`0x00000460`) |

*Note:* `S_CT2` and `S_PK1` are raw concatenated bytes inside the single SSH `string S_REPLY`.

#### Shared Secret `K` and Exchange Hash `H` (RFC 10042 §2.4–2.5)

- `K_PQ`: 32 bytes (ML-KEM shared secret).
- `K_CL`:
  - `mlkem1024nistp384-sha384`: 48 bytes (P-384 ECDH `x`-coordinate, fixed-length big-endian, **not** `mpint`).
  - `mlkem768x25519-sha256`: 32 bytes (X25519 shared secret; reject all-zero output per RFC 8731 §3).
- `K = HASH(K_PQ || K_CL)`:
  - `mlkem1024nistp384-sha384`: `SHA-384(byte[32] || byte[48])` -> **48 bytes**.
  - `mlkem768x25519-sha256`: `SHA-256(byte[32] || byte[32])` -> **32 bytes**.
- `H = HASH(string V_C || string V_S || string I_C || string I_S || string K_S || string C_INIT || string S_REPLY || string K)`.
  - `K` is encoded as an SSH `string` (`uint32(48) || K` or `uint32(32) || K`), **not** `mpint`, in both `H` and RFC 4253 §7.2 key derivation (`HASH(string K || H || X || session_id)`).

---

### 3.2 `ssh-mldsa87-p384` Public Key, Signature, and Private Key

All sizes below were verified empirically against OpenSSH 10.7 (`ssh-mldsa-ecdsa.c`, `ssh-keygen`, `ssh-agent`) and `draft-ietf-sshm-composite-sigs-04`.

#### Public Key (Wire Blob & `.pub` Base64 Payload) — Exact size: **2717 bytes** (for uncompressed P-384 `Q`)

```
string    key_type_name           = "ssh-mldsa87-p384"       [4 + 16 = 20 bytes]
string    composite_public_key                               [4 + 2693 = 2697 bytes]
  └─ byte[2592]  mldsa_pk         (FIPS 204 ML-DSA-87 pk)    [2592 bytes]
  └─ string      Q                (uncompressed 0x04||X||Y)  [4 + 97 = 101 bytes]
                                                             Total: 2717 bytes
```

- `.pub` file line format: `ssh-mldsa87-p384 <base64(2717B blob)> <comment>\n`.

#### Message Representative `M'` and Signature (Wire Blob)

```
M' = Prefix || Label || len(ctx) || ctx || SHA512(M)
```

| Field | Value | Size |
| --- | --- | --- |
| `Prefix` | ASCII `"CompositeAlgorithmSignatures2025"` | 32 bytes |
| `Label` | ASCII `"COMPSIG-MLDSA87-ECDSA-P384-SHA512"` | 33 bytes |
| `len(ctx)` | `0x00` (SSH mandates empty context, §4.2.1) | 1 byte |
| `ctx` | empty | 0 bytes |
| `SHA512(M)` | SHA-512 digest of message `M` | 64 bytes |
| **Total `M'`** | | **130 bytes** |

Component signatures:
1. `mldsa_sig = ML-DSA-87.Sign(mldsa_sk, M', ctx=Label)` -> **4627 bytes** (note: `ctx` passed to FIPS 204 ML-DSA-87 is the 33-byte `Label`, NOT empty).
2. `(r, s) = ECDSA-P384.Sign(ecdsa_sk, SHA-384(M'))` using RFC 6979.

Wire signature blob (**4751–4757 bytes** typical, depending on `mpint` leading zero/sign bytes of `r` and `s`):

```
string    signature_type_name     = "ssh-mldsa87-p384"       [4 + 16 = 20 bytes]
string    composite_signature                                [4 + (4627 + len(mpint r) + len(mpint s))]
  └─ byte[4627]  mldsa_sig        (FIPS 204 ML-DSA-87 sig)   [4627 bytes]
  └─ mpint       r                (1..49B + 4B len)          [typically 52 or 53 bytes]
  └─ mpint       s                (1..49B + 4B len)          [typically 52 or 53 bytes]
```

*(Empirical OpenSSH 10.7 sample: `sig_alg` = 20B, `composite_signature` = `4 + 4732`B (`4627 + (4+49) + (4+48)`), total = **4756 bytes**.)*

#### Private Key: Agent Wire Format vs. OpenSSH 10.7 On-Disk Format vs. Draft vs. RFC 10073

**Agent wire format** (`draft-ietf-sshm-composite-sigs-04` §4.1.4, used in `SSH_AGENTC_ADD_IDENTITY` and inner private section of `openssh-key-v1`):

```
string    key_type_name           = "ssh-mldsa87-p384"       [4 + 16 = 20 bytes]
string    composite_public_key                               [4 + 2693 = 2697 bytes]
string    composite_private_key                              [4 + (32 + 4 + len(d))]
  └─ byte[32]    mldsa_seed       (FIPS 204 xi seed)         [32 bytes]
  └─ mpint       d                (P-384 scalar, 1..49B+4B)  [typically 52 or 53 bytes]
```

**OpenSSH 10.7 on-disk format** (`PROTOCOL.key`, PEM armor `-----BEGIN OPENSSH PRIVATE KEY-----` / `-----END OPENSSH PRIVATE KEY-----`, unencrypted):

```
byte[15]  AUTH_MAGIC              = "openssh-key-v1\0"       [15 bytes]
string    ciphername              = "none"                   [4 + 4 = 8 bytes]
string    kdfname                 = "none"                   [4 + 4 = 8 bytes]
string    kdfoptions              = ""                       [4 + 0 = 4 bytes]
uint32    num_keys                = 1                        [4 bytes]
string    publickey1              = (2717B wire pub blob)    [4 + 2717 = 2721 bytes]
string    private_section                                    [4 + padded_len]
  └─ uint32  checkint1                                       [4 bytes]
  └─ uint32  checkint2            (MUST == checkint1)        [4 bytes]
  └─ string  key_type_name        = "ssh-mldsa87-p384"       [20 bytes]
  └─ string  composite_public_key                            [2697 bytes]
  └─ string  composite_private_key (32B seed || mpint d)     [typically 88 or 89 bytes]
  └─ string  comment                                         [4 + len(comment)]
  └─ byte[]  padding              = 0x01, 0x02, ... to 8B    [0..7 bytes, block_size=8 for "none"]
```

*(Empirical OpenSSH 10.7 sample with comment `"ubuntu@devin-box"` (16B) and 48B `d`: header + pub1 = 2760B, `private_section` = `4 + 2840`B (7 bytes pad `[1..7]`), total decoded = **5604 bytes**.)*

#### Every Difference Between Draft, RFC 10073, and OpenSSH 10.7 On-Disk

1. **`draft-ietf-sshm-composite-sigs-04` vs. OpenSSH 10.7 wire & on-disk:**
   - **Wire public key, signature, and agent private key:** **Zero differences** between `-04` and OpenSSH 10.7 (`ssh-mldsa-ecdsa.c` — note comment on line 18 says `-01`, and the wire formats did not change between `-01` and `-04`).
   - **On-disk private key:** `-04` §4.1.4 explicitly declares on-disk storage out of scope ("may also be used as the basis of on-disk key formats, though these are beyond the scope of this document"). OpenSSH 10.7 wraps the `-04` §4.1.4 record inside `PROTOCOL.key` (`openssh-key-v1\0` envelope, duplicate `publickey1`, two `checkint`s, `comment`, and `1,2,3,...` padding to 8-byte boundary for `cipher="none"`).
2. **`draft-ietf-sshm-composite-sigs-00` vs. OpenSSH 10.7:**
   - `-00` §4.2.2.2 had a typo: `byte[4896] mldsa_sig`. OpenSSH 10.7 and `-01`..`-04` use the true FIPS 204 ML-DSA-87 size **`byte[4627]`**.
   - `-00` did not state the ECDSA hash (SHA-384) or nonce method (RFC 6979); OpenSSH 10.7 and `-04` use SHA-384 (note: OpenSSH uses OpenSSL's `EVP_DigestSign`, which uses randomized `k` unless deterministic ECDSA is configured, whereas `-04` §4.2.2.2 mandates RFC 6979; both produce valid ECDSA signatures verified identically).
3. **RFC 10073 (LAMPS X.509) vs. `draft-ietf-sshm-composite-sigs-04` / OpenSSH 10.7:**
   - RFC 10073 encodes the ECDSA public key `Q` as raw SEC 1 bytes (no SSH `string` length prefix), private key `d` as ASN.1 `ECPrivateKey` (not SSH `mpint`), and ECDSA signature as ASN.1 DER `Ecdsa-Sig-Value` (not SSH `mpint r || mpint s`).
   - `draft-ietf-sshm-composite-sigs-04` and OpenSSH 10.7 use SSH encodings (`string Q`, `mpint d`, `mpint r || mpint s`) while keeping the exact RFC 10073 cryptographic core (`Prefix`, `Label`, `M'`, `ML-DSA-87` with `ctx=Label`, `ECDSA-P384` with SHA-384).

---

## 4. Evolution of Composite Signature Drafts (`-00` to `-04` & RFC 10073)

- **LAMPS composite draft** (`draft-ietf-lamps-pq-composite-sigs-19`) was published as **RFC 10073** on **2026-11-06**.
- **`draft-ietf-sshm-composite-sigs`** has advanced four revisions past `-00` (2026-08-21) to **`draft-ietf-sshm-composite-sigs-04`** (2026-12-23):
  - **`-00` -> `-01` (2026-11-17):** Fixed `ssh-mldsa87-p384` `mldsa_sig` length from `byte[4896]` to **`byte[4627]`**; specified ECDSA-P384 uses **SHA-384** and **RFC 6979**; added §5 SSH Certificates (`ssh-mldsa44-ed25519-cert`, `ssh-mldsa87-p384-cert`); added §6 SSHFP DNS RRs & §8.2 IANA SSHFP table; added §9 Implementation Status; added Appendix with example public/private keys.
  - **`-01` -> `-02` (2026-12-21):** Updated LAMPS reference to **RFC 10073** and SSH agent reference in §5.2 to **RFC 9987**.
  - **`-02` -> `-03` (2026-12-21):** Case typo fix (`MLDSA44-ED25519` -> `MLDSA44-Ed25519` in Table 2).
  - **`-03` -> `-04` (2026-12-23):** Assigned IANA SSHFP algorithm numbers `7` (`MLDSA44-Ed25519`) and `8` (`MLDSA87-P384`); expanded Appendix to **"Example keys and signatures"** with full test vectors for both schemes.

---

## 5. Strict KEX, Extension Negotiation (`ext-info`), and AES-GCM Nonce Layout

### 5.1 Pseudo-Algorithm Markers in `kex_algorithms`

In the **initial** `SSH_MSG_KEXINIT` only (MUST NOT be sent in rekey `SSH_MSG_KEXINIT`, and MUST be ignored if received during rekey):

- **Client** appends: `ext-info-c,kex-strict-c,kex-strict-c-v00@openssh.com`
- **Server** appends: `ext-info-s,kex-strict-s,kex-strict-s-v00@openssh.com`

Rules (RFC 8308 §2, `draft-ietf-sshm-strict-kex-03` §3, OpenSSH 10.7 `kex.c` lines 104–105, 998–1008):
1. **Strict KEX activation:** Enable strict KEX iff client and server share a matching pair — either (`kex-strict-c` + `kex-strict-s`) OR (`kex-strict-c-v00@openssh.com` + `kex-strict-s-v00@openssh.com`). Do NOT enable if one side offers only the standard name and the other only `-v00@openssh.com`. Offering both guarantees interop with OpenSSH 10.7 (which currently checks only `-v00@openssh.com`) and future RFC peers.
2. **Strict KEX enforcement:**
   - `SSH_MSG_KEXINIT` MUST be the very first packet received (sequence number 0).
   - No non-KEX messages (including `SSH_MSG_IGNORE`, `SSH_MSG_DEBUG`, `SSH_MSG_UNIMPLEMENTED`) are permitted before initial `SSH_MSG_NEWKEYS`. Any unexpected or repeated KEX message immediately terminates the connection.
   - Sequence number MUST NOT wrap before initial `SSH_MSG_NEWKEYS`.
   - Reset send sequence number to `0` immediately after sending `SSH_MSG_NEWKEYS`, and reset receive sequence number to `0` immediately after receiving `SSH_MSG_NEWKEYS` (applies to initial KEX and every rekey).
3. **`ext-info` (RFC 8308):**
   - If the peer sent `ext-info-c` (when we are server), send `SSH_MSG_EXT_INFO` (msg 7) immediately after our initial `SSH_MSG_NEWKEYS` containing `"server-sig-algs"` = `"ssh-mldsa87-p384,ecdsa-sha2-nistp384"` (or the configured subset).
   - If any pseudo-algorithm (`ext-info-*`, `kex-strict-*`) is ever selected as the negotiated KEX algorithm, disconnect immediately.
   - Note: `noshor` SHOULD require strict KEX by default (or make non-strict peers a hard error — see Open Question Q1).

### 5.2 `aes256-gcm@openssh.com` Wire Format & Nonce Layout (RFC 5647 + `draft-miller-sshm-aes-gcm-01`)

- **Negotiation (`draft-miller-sshm-aes-gcm-01` §2):**
  - Offer `aes256-gcm@openssh.com` in `encryption_algorithms_client_to_server` and `encryption_algorithms_server_to_client` ONLY.
  - Do **not** list it in `mac_algorithms_*`. When `aes256-gcm@openssh.com` is selected, skip MAC negotiation entirely (disjoint `mac_algorithms` MUST NOT fail KEX; `noshor` sends empty `""` or ignores peer's MAC list).
- **Key derivation (RFC 4253 §7.2, RFC 5647 §5.1):**
  - Initial IV (12 bytes): first 12 bytes of `HASH(string K || H || "A" || session_id)` (c2s) and `"B"` (s2c).
  - Encryption key (32 bytes): first 32 bytes of `HASH(string K || H || "C" || session_id)` (c2s) and `"D"` (s2c).
  - Integrity keys `"E"` / `"F"` are unused.
- **12-byte Nonce (IV) layout (RFC 5647 §7.1):**
  ```
  byte[4]   fixed                (bytes 0..4 of Initial IV; constant for key lifetime)
  uint64    invocation_counter   (bytes 4..12 of Initial IV as big-endian u64;
                                  incremented by 1 wrapping mod 2^64 AFTER each packet)
  ```
  *(OpenSSH `cipher.c` / OpenSSL `EVP_CTRL_GCM_IV_GEN` increments bytes 4..11 as big-endian `uint64` after each packet. Rekeying replaces the key and IV long before `invocation_counter` can repeat.)*
- **Binary packet framing (RFC 5647 §7.2–7.3):**
  ```
  uint32    packet_length        (plaintext on wire; passed as 4-byte AAD to AES-256-GCM)
  byte[N]   ciphertext           (AES-256-GCM encryption of: byte padding_length || payload || random_padding)
  byte[16]  auth_tag             (full 16-byte GCM tag; truncated tags forbidden)
  ```
  - `packet_length == N` MUST be a multiple of 16 (`>= 16`), with `4 <= padding_length <= 255` and `packet_length >= padding_length + 1`.
  - On decrypt: verify `packet_length` bounds BEFORE allocating; authenticate `AAD = packet_length (4B)` + `ciphertext` + `auth_tag (16B)` before returning or inspecting any plaintext byte. On tag failure, wipe buffer and terminate connection.

---

## 6. Proposed Rekey Limits vs. OpenSSH 10.7

### OpenSSH 10.7 Behavior (`packet.c` lines 1117–1166, `servconf.c`, `readconf.c`)

- Default `RekeyLimit` is `0 0` (no time limit; volume limit falls back to cipher hard limit).
- Hard block limit for 16-byte block ciphers (`enc->block_size >= 16`, which includes `aes256-gcm@openssh.com`):
  `hard_max_blocks = 1ULL << (16 * 2) = 2^32 blocks` = **64 GiB** (`2^36` bytes) per direction.
- Hard packet limit (`MAX_PACKETS`): **`2^31` packets** per direction (RFC 4344 §3.1).
- Rekeying is checked on both sent and received counters (`p_send` / `p_read`) and is only initiated after user authentication completes (`after_authentication`).

### `noshor` Proposed Rekey Policy

- **Soft trigger (initiate `SSH_MSG_KEXINIT`):** whichever occurs first in **either** direction (sent or received):
  1. **1 GiB** (`2^30` bytes = `2^26` AES blocks) encrypted/decrypted,
  2. **1 hour** (3600 seconds) elapsed since last `SSH_MSG_NEWKEYS`, or
  3. **`2^31` packets** (matching RFC 4344 §3.1 and OpenSSH `MAX_PACKETS`).
- **Hard ceiling (mandatory disconnect if peer refuses to complete rekey):**
  - **2 GiB** data OR **`2^31 + 2^16` packets** OR **60 seconds** after soft trigger without completing `SSH_MSG_NEWKEYS`, whichever comes first.
  - Note: NIST SP 800-38D §8.3 limits AES-GCM invocations under a single key to `2^32` (and `2^36` bytes); our 1 GiB / `2^31`-packet soft limit and 2 GiB hard ceiling stay strictly below both NIST SP 800-38D and OpenSSH's 64 GiB default.

---

## 7. Audit of Blood v0.0.25 `pkg/tls` for P-384

Inspected `/tmp/blood-v0.0.25/pkg/tls/{ecdsa,sign,types,package}.blood` and `.github/workflows/crypto-{binsec,ctgrind,wycheproof}.yml` + `tools/{binsec,ctgrind,wycheproof}/`.

### 7.1 Public P-384 API in `pkg/tls`

| Symbol | Signature | Behavior |
| --- | --- | --- |
| `tls.Curve` | `pub enum Curve { P256, P384 }` + `Curve.len(Curve) -> u64` | `Curve.P384.len() == 48` |
| `tls.ec_point_valid` | `pub fn ec_point_valid(curve: Curve, point: [u8]) -> bool` | Checks 97B `0x04 \|\| X \|\| Y`, `X,Y < p`, on curve; rejects compressed/hybrid/infinity. Does not trap. |
| `tls.p384_scalar_valid` | `pub fn p384_scalar_valid(d: [u8; 48]) -> bool` | Checks `1 <= d < n`; wipes temporary limbs. |
| `tls.p384_public_into` / `p384_public` | `pub fn p384_public_into(d: [u8; 48], mut out: [u8]) requires out.len == 97` | Computes `d·G` uncompressed. Calls `ec_scalar_accepted` (traps if `d` invalid). |
| `tls.p384_shared_into` / `p384_shared` | `pub fn p384_shared(d: [u8; 48], peer: [u8]) -> Secret48 fails { BadKeyShare }` | Validates `peer` via `ec_point_read` (returns `BadKeyShare` on bad peer point without trapping); returns linear `Secret48`. Traps if `d` invalid. |
| `tls.ecdsa_p384_sign` | `pub fn ecdsa_p384_sign(d: [u8; 48], digest: [u8]) -> Vec<u8>` | RFC 6979 deterministic ECDSA-P384 (SHA-384 for 48B digest); returns strict ASN.1 DER `SEQUENCE { r, s }`. Traps if `d` invalid. |
| `tls.ecdsa_verify` | `pub fn ecdsa_verify(curve: Curve, point: [u8], digest: [u8], sig: [u8]) fails { BadSignature }` | Strict DER verification (`r, s in [1, n-1]`, rejects non-minimal DER, trailing bytes, invalid points). Does not trap. |
| `tls.Secret48` | `pub linear struct Secret48` (`from_array`, `expose`, `zeroize`, `wipe`, `Show -> "<REDACTED>"`) | Linear 48B secret wrapper. |

### 7.2 Constant-Time Analysis & Blood CI Coverage

- **Implementation:** `ec_p384_mul` uses a constant-time windowed/comb ladder over 6-limb Montgomery arithmetic with opaque `std.crypto.ct_mask_u64` masks; wipes locals, tables, and scratch on exit. `ecdsa_p384_sign` uses RFC 6979 + `ec_p384_mul` + Montgomery `p384_n_inv_into` and wipes all temporaries.
- **CI checks in Blood v0.0.25:**
  1. **`crypto-binsec.yml` (BINSEC/Rel `-checkct` formal symbolic CT check on x86-64 binary):** verifies `p384_scalar_valid`, `p384_public` (`p384_public_into`), and `p384_shared` as `secure`. (`ecdsa_p384_sign` is not yet in `targets.tsv`.)
  2. **`crypto-ctgrind.yml` (Valgrind Memcheck taint analysis):** covers `tls-ec-mul` and `tls-ecdsa-sign` under tracked `KNOWN_LEAKS` with **0 Memcheck errors** inside `ec_p384_mul` and modular inversion; the only tracked findings are the `ec_scalar_accepted` `requires` check, RFC 6979 `r/s == 0` retry, and public DER `(r, s)` serialization (missing declassification hooks).
  3. **`crypto-wycheproof.yml` (C2SP/wycheproof `cb2308fa`):** runs **790** `ecdh_secp384r1_ecpoint_test.json` + **1,047** `ecdh_secp384r1_test.json` + **3,096** ECDSA P-384 vectors (including **504** `ecdsa_secp384r1_sha384_test.json` and **542** `ecdsa_secp384r1_sha512_test.json`), 0 skipped.
- **Caveats:**
  - `pkg/tls/package.blood` declares `caps: [.Fs]` (solely for `TrustStore.system()`), and has no FFI.
  - `ecdsa_p384_sign` / `ecdsa_verify` use ASN.1 DER; SSH uses `mpint r || mpint s`. Converting between strict DER and `(mpint r, mpint s)` is ~30 lines of pure parsing/formatting.
  - Callers MUST validate local private scalar `d` with `tls.p384_scalar_valid(d)` before calling `p384_public*`, `p384_shared*`, or `ecdsa_p384_sign` so `ec_scalar_accepted` can never trap.

### 7.3 Recommendation

**Use Blood's `pkg/tls` (pinned to `v0.0.25`) for P-384**, wrapped behind a small adapter that (a) pre-validates local scalars before every call and (b) converts between SSH `(mpint r, mpint s)` and strict ASN.1 DER. Rewriting P-384 field/curve/Montgomery arithmetic in `blood-pq` would forfeit BINSEC/Rel, ctgrind, and 4,933 Wycheproof P-384 vectors for no security gain. *(If `blood-pq` or a sans-I/O protocol package must avoid `caps: [.Fs]`, flag to the supervisor — see Open Question Q3.)*

---

## 8. OpenSSH 10.7 `ssh-agent` Behavior for `ssh-mldsa87-p384`

Verified against `RFC 9987`, OpenSSH 10.7 `ssh-agent.c`, and live RPC against `/tmp/openssh-10.7/ssh-agent` over a throwaway UNIX socket:

1. **Adding a key (`SSH_AGENTC_ADD_IDENTITY` = 17):** Uses the exact `draft-ietf-sshm-composite-sigs-04` §4.1.4 wire format (`string "ssh-mldsa87-p384" || string composite_public_key || string composite_private_key || string comment`).
2. **Listing keys (`SSH_AGENTC_REQUEST_IDENTITIES` = 11 -> `SSH_AGENT_IDENTITIES_ANSWER` = 12):**
   - Returns `uint32 nkeys`, then per key: `string key_blob || string comment`.
   - For `ssh-mldsa87-p384`, `key_blob` is byte-for-byte identical to the 2717-byte wire public key blob (`string "ssh-mldsa87-p384" || string composite_public_key`).
   - `ssh-add -l` displays: `640 SHA256:<b64> <comment> (MLDSA87-P384)`.
3. **Signing (`SSH_AGENTC_SIGN_REQUEST` = 13 -> `SSH_AGENT_SIGN_RESPONSE` = 14):**
   - Request: `byte 13 || string key_blob || string data || uint32 flags` (`flags = 0`; `agent_decode_alg` in `ssh-agent.c` only inspects RSA SHA-2 flags for `KEY_RSA*` and returns `NULL` for `ssh-mldsa87-p384`, using its sole algorithm name).
   - Response: `byte 14 || string signature`, where `signature` is the exact `draft-ietf-sshm-composite-sigs-04` §4.2.2.3 wire signature blob (`string "ssh-mldsa87-p384" || string (byte[4627] mldsa_sig || mpint r || mpint s)`).

---

## 9. Normative Requirements

### Key Exchange (`KEX`)
- **KEX-1:** Offer and accept ONLY `mlkem1024nistp384-sha384` and `mlkem768x25519-sha256` (RFC 10042 §2.3.2–2.3.3). Never offer or accept any KEX without ML-KEM.
- **KEX-2:** Use message numbers `30` (`SSH_MSG_KEX_HYBRID_INIT`) and `31` (`SSH_MSG_KEX_HYBRID_REPLY`) (RFC 10042 §2.2).
- **KEX-3:** Encode `C_INIT = C_PK2 || C_PK1` (PQ first, classical second) and `S_REPLY = S_CT2 || S_PK1` with exact length checks (`1665B` for `mlkem1024nistp384-sha384`; `1216B` / `1120B` for `mlkem768x25519-sha256`) before decapsulation or ECDH (RFC 10042 §2.1).
- **KEX-4:** Validate ML-KEM encapsulation keys per FIPS 203 §7.2 before encapsulating (RFC 10042 §2.1).
- **KEX-5:** Send P-384 ephemeral points uncompressed (`0x04 || X || Y`, 97B). Validate every received P-384 point is on-curve and not infinity (RFC 5656 §4). Reject all-zero X25519 shared secrets (RFC 8731 §3).
- **KEX-6:** Compute `K = HASH(K_PQ || K_CL)` over fixed-length raw byte arrays (`32B || 48B` with SHA-384, or `32B || 32B` with SHA-256) and encode `K` as an SSH `string` (never `mpint`) in `H` and key derivation (RFC 10042 §2.4–2.5).
- **KEX-7:** Generate fresh ephemeral ML-KEM and ECDH keypairs for every initial KEX and every rekey; never reuse KEM randomness (RFC 10042 §5).
- **KEX-8:** On any KEX validation failure, disconnect with `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` (3) (RFC 10042 §2.1).
- **KEX-9:** Include `ext-info-c,kex-strict-c,kex-strict-c-v00@openssh.com` (client) or `ext-info-s,kex-strict-s,kex-strict-s-v00@openssh.com` (server) in initial `SSH_MSG_KEXINIT` only; omit on rekey and ignore if received on rekey (RFC 8308 §2; `draft-ietf-sshm-strict-kex-03` §3.1).
- **KEX-10:** Enable strict KEX only on matching pair (`kex-strict-[cs]` OR `kex-strict-[cs]-v00@openssh.com`), disallow all non-KEX messages before initial `SSH_MSG_NEWKEYS`, verify `SSH_MSG_KEXINIT` is seq 0, and reset send/receive sequence numbers to 0 after each `SSH_MSG_NEWKEYS` (`draft-ietf-sshm-strict-kex-03` §3.1–3.3).
- **KEX-11:** Disconnect if any pseudo-algorithm marker is selected as the negotiated KEX algorithm (RFC 8308 §2.2).
- **KEX-12:** Initiate rekey on soft limits (1 GiB, 1 hour, or `2^31` packets in either direction) and disconnect at hard ceilings (2 GiB, `2^31 + 2^16` packets, or 60s stalled rekey).

### Keys & Storage (`KEY`)
- **KEY-1:** Offer and accept ONLY `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` for host keys and user keys.
- **KEY-2:** `noshor key new` generates `ssh-mldsa87-p384` keys using `ML-DSA.KeyGen_internal` (32B seed) and P-384 keygen from `std.sys.Random` (`draft-ietf-sshm-composite-sigs-04` §4.1.2).
- **KEY-3:** Encode/decode `ssh-mldsa87-p384` public keys per `draft-ietf-sshm-composite-sigs-04` §4.1.2.1 & §4.1.3 (`string "ssh-mldsa87-p384" || string (byte[2592] mldsa_pk || string Q)`). Validate `Q` on decode.
- **KEY-4:** Encode/decode `ecdsa-sha2-nistp384` public keys per RFC 5656 §3.1 (`string "ecdsa-sha2-nistp384" || string "nistp384" || string Q`). Validate `Q` on decode.
- **KEY-5:** Read and write unencrypted OpenSSH private keys (`openssh-key-v1\0`, `cipher="none"`, `kdf="none"`, `kdfoptions=""`, matching `checkint`, sequential `1..N` padding) per `PROTOCOL.key`. Reject encrypted on-disk keys with a clear message directing the user to `ssh-agent`.
- **KEY-6:** Verify `d` is in `[1, n-1]` and matches `Q` when loading any P-384 or `ssh-mldsa87-p384` private key; verify expanded ML-DSA-87 `pk` from `mldsa_seed` matches stored `mldsa_pk`.
- **KEY-7:** Display both `SHA256:<unpadded-base64>` (matching OpenSSH) and `SHA384:<unpadded-base64>` fingerprints over the wire public key blob.
- **KEY-8:** Refuse unknown or mismatched host keys unconditionally; never prompt "continue connecting?".

### Signatures (`SIG`)
- **SIG-1:** For `ssh-mldsa87-p384`, construct `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P384-SHA512" || 0x00 || SHA512(M)` (130 bytes) (`draft-ietf-sshm-composite-sigs-04` §4.2.1–4.2.2.2).
- **SIG-2:** Sign `M'` with `ML-DSA-87.Sign(sk, M', ctx="COMPSIG-MLDSA87-ECDSA-P384-SHA512")` (4627B) and `ECDSA-P384.Sign(d, SHA-384(M'))` using RFC 6979 (`draft-ietf-sshm-composite-sigs-04` §4.2.2.2).
- **SIG-3:** Encode `ssh-mldsa87-p384` wire signature as `string "ssh-mldsa87-p384" || string (byte[4627] mldsa_sig || mpint r || mpint s)` (§4.2.2.2–4.2.2.3).
- **SIG-4:** Verify BOTH ML-DSA-87 and ECDSA-P384 signatures; reject if either fails, if lengths are wrong, or if trailing bytes exist (§4.2.2.4.2).
- **SIG-5:** For `ecdsa-sha2-nistp384`, hash `M` with SHA-384, sign with RFC 6979, and encode as `string "ecdsa-sha2-nistp384" || string (mpint r || mpint s)` (RFC 5656 §3.1.2).
- **SIG-6:** Reject non-canonical `mpint` encodings and `r`/`s` outside `[1, n-1]`.
- **SIG-7:** Never reuse component key material across composite and standalone keys (`draft-ietf-sshm-composite-sigs-04` §7; RFC 10073 §9.3).

### Encryption & Transport (`ENC`, `TRANS`)
- **ENC-1:** Offer and accept ONLY `aes256-gcm@openssh.com` in `encryption_algorithms_*`; offer no separate MAC and skip MAC negotiation (`draft-miller-sshm-aes-gcm-01` §2.2).
- **ENC-2:** Offer and accept ONLY `none` in `compression_algorithms_*`.
- **ENC-3:** Use 12-byte GCM IV (`uint32 fixed || uint64 invocation_counter`, big-endian increment after each packet), 4-byte plaintext `packet_length` as AAD, and full 16-byte authentication tag (RFC 5647 §6.2–7.3).
- **ENC-4:** Enforce `packet_length % 16 == 0`, `packet_length >= 16`, `4 <= padding_length <= 255`, and `packet_length <= max_packet_size` before decrypting.
- **ENC-5:** Never release or parse plaintext before the 16-byte GCM tag verifies in constant time; disconnect immediately on tag failure.
- **TRANS-1:** Exchange SSH-2.0 version banner (`SSH-2.0-noshor_<ver>\r\n`); reject banners > 255 bytes or non-SSH-2.0 (RFC 4253 §4.2).
- **TRANS-2:** Support uncompressed payloads up to at least 32768 bytes and total packet size up to 35000 bytes (RFC 4253 §6.1; RFC 10042 §3); enforce hard upper caps on packet length, list lengths, string lengths, channels, and buffers.
- **TRANS-3:** Send `SSH_MSG_EXT_INFO` (msg 7) with `"server-sig-algs"` after initial `SSH_MSG_NEWKEYS` when peer advertised `ext-info-c` (RFC 8308 §2.3, §3.1).
- **TRANS-4:** Protocol state machine performs zero I/O (bytes in, bytes/events out).

### Authentication & Agent (`AUTH`, `AGENT`)
- **AUTH-1:** Support ONLY `"publickey"` authentication (RFC 4252 §7). Reject `"password"`, `"keyboard-interactive"`, `"hostbased"`, and `"none"`.
- **AUTH-2:** Accept only `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` in `SSH_MSG_USERAUTH_REQUEST`.
- **AGENT-1:** Implement SSH agent client over `SSH_AUTH_SOCK` (`RFC 9987`): `SSH_AGENTC_REQUEST_IDENTITIES` (11) -> `SSH_AGENT_IDENTITIES_ANSWER` (12) and `SSH_AGENTC_SIGN_REQUEST` (13) -> `SSH_AGENT_SIGN_RESPONSE` (14).
- **AGENT-2:** Send `flags = 0` for `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` sign requests; ignore unsupported key types returned by the agent without failing.
- **AGENT-3:** Enforce strict message size limits on agent responses before allocating.

### Security & Implementation Hygiene (`SEC`, `OPS`)
- **SEC-1:** No secret in any branch, array index, loop bound, `/` or `%`; use `std.crypto.ct_*` helpers and constant-time tag/secret comparisons.
- **SEC-2:** Wrap all secrets in `std.crypto.Secret` (or `tls.Secret48`) and wipe on every exit path; code holding secrets must never trap on peer input.
- **SEC-3:** Source all randomness exclusively from `std.sys.Random`; fail closed.
- **SEC-4:** Use `std.SecureMap` for any map keyed by peer-chosen values.
- **SEC-5:** Strip/sanitize control characters from all peer-supplied text (banner, disconnect reason, comments) before display.
- **SEC-6:** Never log or print private keys, seeds, shared secrets, session keys, or decrypted plaintext.
- **OPS-1:** Pin Blood `v0.0.25`; commit `package.lock`; gate every commit on `blood check`, `blood lint`, `blood test --release`.

---

## 10. Open Questions for the Supervisor

1. **Q1 — Require strict KEX or allow fallback?** Should `noshor` *require* strict KEX (disconnect if the peer does not advertise `kex-strict-*`), or allow non-strict peers? (Note: `aes256-gcm@openssh.com` is itself immune to Terrapin per `draft-ietf-sshm-strict-kex-03` §2.2, and OpenSSH 9.6+ / 10.7 always advertises `kex-strict-*-v00@openssh.com`, so requiring strict KEX has zero cost against OpenSSH 10.7 while hardening the initial KEX state machine.)
2. **Q2 — Compressed P-384 points from peers:** RFC 5656 §4 and RFC 10042 §2.3.2 allow peers to send compressed P-384 points (`0x02`/`0x03`, 49 bytes). OpenSSH always sends uncompressed (97 bytes), and Blood `pkg/tls` `ec_point_valid` / `p384_shared` accepts uncompressed only. Should `noshor` reject compressed points (matching OpenSSH + `pkg/tls`), or implement point decompression?
3. **Q3 — `pkg/tls` `caps: [.Fs]` in `noshor` / `blood-pq`:** Blood v0.0.25 `pkg/tls` declares `caps: [.Fs]` (for `TrustStore.system()`). Confirm that depending on `pkg/tls` for P-384 (behind a thin adapter) is approved despite `caps: [.Fs]`, or whether you want P-384 reimplemented in `blood-pq` with zero `caps`.
4. **Q4 — `mlkem1024nistp384-sha384` interop testing:** OpenSSH 10.7 (`V_10_7_P1`) does **not** implement `mlkem1024nistp384-sha384` (only `mlkem768x25519-sha256` and `mlkem768nistp256-sha256`). Confirm that `mlkem1024nistp384-sha384` should be verified via `noshor`-to-`noshor` + RFC 10042 / FIPS 203 / Wycheproof vectors, while OpenSSH 10.7 interop tests use `mlkem768x25519-sha256`.
5. **Q5 — `mac_algorithms` field in `SSH_MSG_KEXINIT`:** `draft-miller-sshm-aes-gcm-01` §2 specifies skipping MAC negotiation when an AEAD is chosen, even if `mac_algorithms` is empty or disjoint. Should `noshor` send an empty `mac_algorithms` list `""` (strictly "no separate MAC"), or test whether OpenSSH 10.7 accepts `""` when `aes256-gcm@openssh.com` is selected? (Can be tested empirically in P1/P2.)
