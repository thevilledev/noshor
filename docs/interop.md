# Interoperability Verification

Repeatable test harness: `scripts/interop.sh` (runs exclusively on `127.0.0.1` with ephemeral high ports and throwaway keys in `/tmp`; never touches `~/.ssh` or system `sshd`).

## Environment Tested

- `noshor`: `0.1.0` (built with Blood `0.0.25`, `--release --frozen`)
- OpenSSH 10.7: `OpenSSH_10.7p2, OpenSSL 3.0.2 15 Mar 2022` (built from `openssh-10.7p1.tar.gz`)
- Legacy OpenSSH (< 9.9): `OpenSSH_8.9p1 Ubuntu-3ubuntu0.16, OpenSSL 3.0.2 15 Mar 2022`

## How to Run

```sh
OPENSSH_DIR=/path/to/openssh-10.7 NOSHOR_BIN=./noshor-bin scripts/interop.sh
```

## Interoperability Matrix (55/55 Passed)

### 1. Bidirectional `noshor` <-> OpenSSH 10.7 (`mlkem768x25519-sha256`, `aes256-gcm@openssh.com`, `none`)

| Direction | Host Key | User Key | Exec | Rekey (`RekeyLimit 64K`, 300 KB) | PTY | SFTP | `ssh-agent` | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `noshor` -> OpenSSH 10.7 `sshd` | `ssh-mldsa87-p384` | `ssh-mldsa87-p384` | Pass | Pass | Pass | Pass (`noshor cp` up/down/recursive) | Pass (OpenSSH 10.7 `ssh-agent`) | **Pass** |
| `noshor` -> OpenSSH 10.7 `sshd` | `ssh-mldsa87-p384` | `ecdsa-sha2-nistp384` | Pass | Pass | Pass | Pass | Pass (OpenSSH 10.7 `ssh-agent`) | **Pass** |
| `noshor` -> OpenSSH 10.7 `sshd` | `ecdsa-sha2-nistp384` | `ssh-mldsa87-p384` | Pass | Pass | Pass | Pass (`noshor cp` up/down/recursive) | — | **Pass** |
| `noshor` -> OpenSSH 10.7 `sshd` | `ecdsa-sha2-nistp384` | `ecdsa-sha2-nistp384` | Pass | Pass | Pass | Pass | — | **Pass** |
| OpenSSH 10.7 `ssh`/`sftp` -> `noshor serve` | `ssh-mldsa87-p384` | `ssh-mldsa87-p384` | Pass | Pass | Pass | Pass (`sftp -b` put/get/mkdir/rename/ls/rm/rmdir) | — | **Pass** |
| OpenSSH 10.7 `ssh`/`sftp` -> `noshor serve` | `ssh-mldsa87-p384` | `ecdsa-sha2-nistp384` | Pass | Pass | — | — | — | **Pass** |
| OpenSSH 10.7 `ssh`/`sftp` -> `noshor serve` | `ecdsa-sha2-nistp384` | `ssh-mldsa87-p384` | Pass | Pass | Pass | Pass (`sftp -b` put/get/mkdir/rename/ls/rm/rmdir) | — | **Pass** |
| OpenSSH 10.7 `ssh`/`sftp` -> `noshor serve` | `ecdsa-sha2-nistp384` | `ecdsa-sha2-nistp384` | Pass | Pass | — | — | — | **Pass** |

### 2. `noshor` <-> `noshor` (`mlkem1024nistp384-sha384` + `--strict`)

| Direction | KEX | Host & User Key | Exec | PTY | SFTP (`noshor cp`) | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `noshor --strict` -> `noshor serve --strict` | `mlkem1024nistp384-sha384` | `ssh-mldsa87-p384` | Pass | Pass | Pass | **Pass** |

### 3. Default OpenSSH 10.7 Server (`ssh-keygen -A`, zero algorithm overrides)

- `ssh-keygen -A` generated all five default host keys (`RSA`, `ECDSA`, `ED25519`, `MLDSA44-ED25519`, `MLDSA87-P384`).
- Before adding the host key to the trust store, `noshor` refused to connect (no TOFU).
- After `noshor trust add`, `noshor` negotiated `mlkem768x25519-sha256` + `ssh-mldsa87-p384` + `aes256-gcm@openssh.com` and executed remote commands cleanly.

### 4. OpenSSH 10.7 with P-384-Only Host Key (`ecdsa-sha2-nistp384`)

- `noshor probe` and `noshor -v` explicitly labeled the host key `classical`.
- Default `noshor` connected cleanly once the P-384 host key was trusted.
- Both `noshor probe --strict` and `noshor --strict` refused the connection with a clear error message.

### 5. Negative / Refused-Algorithm Matrix (All Refused with Clear Error Messages)

| Category | Refused Peer Setting | Direction Tested | Result |
| --- | --- | --- | --- |
| Refused KEX | `curve25519-sha256` | `noshor` -> OpenSSH 10.7 `sshd` | **Refused** |
| Refused KEX | `sntrup761x25519-sha512` | `noshor` -> OpenSSH 10.7 `sshd` | **Refused** |
| Refused KEX | `ecdh-sha2-nistp384` | `noshor` -> OpenSSH 10.7 `sshd` | **Refused** |
| Refused host key | `ssh-ed25519` | `noshor` -> OpenSSH 10.7 `sshd` | **Refused** |
| Refused host key | `rsa-sha2-512` | `noshor` -> OpenSSH 10.7 `sshd` | **Refused** |
| Refused host key | `ecdsa-sha2-nistp256` | `noshor` -> OpenSSH 10.7 `sshd` | **Refused** |
| Refused user key | `ssh-ed25519` | OpenSSH 10.7 `ssh` -> `noshor serve` & `noshor key check` | **Refused** |
| Refused user key | `rsa-sha2-512` | OpenSSH 10.7 `ssh` -> `noshor serve` & `noshor key check` | **Refused** |
| Refused user key | `ecdsa-sha2-nistp256` | OpenSSH 10.7 `ssh` -> `noshor serve` & `noshor key check` | **Refused** |
| Refused cipher | `chacha20-poly1305@openssh.com` | Both directions | **Refused** |
| Refused cipher | `aes128-gcm@openssh.com` | Both directions | **Refused** |
| Refused cipher | `aes256-ctr` | Both directions | **Refused** |
| Password auth | `PasswordAuthentication yes`, `PubkeyAuthentication no` | Both directions | **Refused** |
| Legacy OpenSSH (< 9.9) | `OpenSSH_8.9p1` `sshd` (no ML-KEM hybrid KEX) | `noshor` -> OpenSSH 8.9 `sshd` | **Refused** |

## What Remains Unverified

- **Independent peer interop for `mlkem1024nistp384-sha384`:** OpenSSH 10.7 implements `mlkem768x25519-sha256` and `mlkem768nistp256-sha256`, not `mlkem1024nistp384-sha384`. No other independent SSH implementation shipping RFC 10042 `mlkem1024nistp384-sha384` was available in this environment. `mlkem1024nistp384-sha384` is verified end-to-end between `noshor` client and `noshor serve` and against RFC 10042 wire/hash unit tests, but independent cross-implementation interop for `mlkem1024nistp384-sha384` remains unverified.
