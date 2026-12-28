# noshor

`noshor` is a single binary that acts as an SSH-2.0 client, ordinary-user server, SFTP copy tool, and key utility written in pure Blood 0.0.25. It allows only ML-KEM hybrid key exchange (`mlkem1024nistp384-sha384`, `mlkem768x25519-sha256`), `ssh-mldsa87-p384` or `ecdsa-sha2-nistp384` keys, and `aes256-gcm@openssh.com`.

**Review status:** No independent external cryptographic or security review has been done. See [SECURITY.md](SECURITY.md).

## Why the name

Shor's algorithm breaks classical Diffie-Hellman, RSA, and ECDSA on a large quantum computer. `noshor` refuses classical-only key exchange and defaults to post-quantum hybrid keys.

## What post-quantum covers here

- **Recorded traffic:** always protected by a hybrid ML-KEM key exchange (`mlkem1024nistp384-sha384` or `mlkem768x25519-sha256`), so a future quantum computer cannot decrypt past sessions.
- **Identity (host and user keys):** post-quantum only when using `ssh-mldsa87-p384`. `ecdsa-sha2-nistp384` is classical and is always labelled `classical` in output; `--strict` rejects it.

## Probe a server

Output captured from `noshor` against a default OpenSSH 10.7 server:

```text
$ noshor probe -p 2222 server.example
key exchange   mlkem768x25519-sha256     post-quantum
host key       ssh-mldsa87-p384          post-quantum
cipher         aes256-gcm                ok
fingerprint    SHA256:XDyiI2HmU87UtFUQetZX8TOXohlHcp2WkFaj7W+v4Q4
fingerprint    SHA384:9MhmsBSuUbTF8cWuRW21Ewbj+8jat7kGuw917jLgd0SIq7Njv0ci+a6NpjtJmfqO
trust          host key is not trusted yet
result         ready for noshor. --strict needs ML-KEM-1024, which this server does not offer.
```

## Quick start

Build `noshor`, start a local server on `127.0.0.1:2222`, trust its host key, and run a command:

```sh
blood build noshor.main -o ./noshor-bin --release --frozen

mkdir -p /tmp/noshor-demo
./noshor-bin serve init --host-key /tmp/noshor-demo/host_key
./noshor-bin key new -f /tmp/noshor-demo/id_mldsa -C demo
cp /tmp/noshor-demo/id_mldsa.pub /tmp/noshor-demo/authorized_keys
chmod 600 /tmp/noshor-demo/authorized_keys

./noshor-bin serve --listen 127.0.0.1 -p 2222 \
  --host-key /tmp/noshor-demo/host_key \
  --authorized-keys /tmp/noshor-demo/authorized_keys &
SERVER_PID=$!
sleep 1

FP=$(./noshor-bin probe -p 2222 127.0.0.1 | awk '/^fingerprint[[:space:]]+SHA256:/ {print $2; exit}')
./noshor-bin trust add --trust-file /tmp/noshor-demo/known_hosts -p 2222 127.0.0.1 --fingerprint "$FP"

./noshor-bin --strict -v --trust-file /tmp/noshor-demo/known_hosts \
  -p 2222 -i /tmp/noshor-demo/id_mldsa "$USER@127.0.0.1" uname -srm

kill "$SERVER_PID"
```

## Server compatibility

| Server | Works with `noshor` | KEX negotiated | Host key | `--strict` |
| --- | --- | --- | --- | --- |
| `noshor serve` | Yes | `mlkem1024nistp384-sha384` | `ssh-mldsa87-p384` | Yes |
| OpenSSH 10.7 (default) | Yes | `mlkem768x25519-sha256` | `ssh-mldsa87-p384` | No (no ML-KEM-1024) |
| OpenSSH 9.9–10.6 with P-384 host key | Yes | `mlkem768x25519-sha256` | `ecdsa-sha2-nistp384` (`classical`) | No |
| OpenSSH 9.9–10.6 without P-384 or ML-DSA host key | Refused | — | — | No |
| Legacy OpenSSH (< 9.9) | Refused | — | — | No |

If an upgraded OpenSSH 10.7 server does not have an `ssh-mldsa87-p384` host key yet, an administrator generates missing default host keys with one command:

```sh
sudo ssh-keygen -A
```

## Handshake and session capture

![noshor SSH-2.0 handshake sequence](docs/handshake.svg)

![Real noshor session against OpenSSH 10.7](docs/session-capture.svg)

## Trust a server

`noshor` never prompts "continue connecting?" and never trusts a key on first use. Probe the host, verify the fingerprint out of band, and add it to the trust store:

```sh
noshor probe server.example
noshor trust add server.example --fingerprint SHA256:<fingerprint>
noshor trust list
noshor trust rm server.example
```

To import supported keys from an existing OpenSSH `known_hosts` file (unsupported key types are skipped and reported):

```sh
noshor trust import ~/.ssh/known_hosts
```

## Make a key

Generate an `ssh-mldsa87-p384` key pair and inspect it:

```sh
noshor key new -f ~/.config/noshor/id_mldsa -C "me@workstation"
noshor key show ~/.config/noshor/id_mldsa.pub
noshor key check ~/.config/noshor/id_mldsa
```

On-disk private keys written by `noshor` are unencrypted (`mode 0600`). To protect a key with a passphrase, encrypt it with OpenSSH 10.7 `ssh-keygen` and use `ssh-agent`:

```sh
ssh-keygen -p -f ~/.config/noshor/id_mldsa
eval "$(ssh-agent -s)"
ssh-add ~/.config/noshor/id_mldsa
noshor --agent alice@server.example
```

## Use it with OpenSSH

Keys created by `noshor key new` use standard OpenSSH 10.7 format. Append `id_mldsa.pub` to `~/.ssh/authorized_keys` on an OpenSSH 10.7 server, then connect or copy files:

```sh
noshor -i ~/.config/noshor/id_mldsa alice@server.example
noshor -i ~/.config/noshor/id_mldsa alice@server.example uname -a
noshor cp -i ~/.config/noshor/id_mldsa local.txt alice@server.example:/tmp/local.txt
noshor cp -r -i ~/.config/noshor/id_mldsa alice@server.example:/tmp/logs ./logs
```

OpenSSH 10.7 `ssh` and `sftp` also connect to `noshor serve`. If a host is named like a subcommand (`serve`, `probe`, `key`, `trust`, `login`, `cp`, `connect`), use `noshor connect serve` or `noshor -- serve` (see [docs/cli-hosts.md](docs/cli-hosts.md)).

## Run the server

`noshor serve` runs only as an ordinary user, refuses `root` (`uid 0` / `euid 0`), never auto-generates host keys, and binds `127.0.0.1:2222` by default.

```sh
noshor serve init --host-key ~/.config/noshor/host_key
noshor serve --host-key ~/.config/noshor/host_key \
  --authorized-keys ~/.config/noshor/authorized_keys
```

Pass `--sftp-root DIR` to enable confined SFTP v3 (disabled by default) or `--strict` to require `mlkem1024nistp384-sha384` and `ssh-mldsa87-p384` only.

## Limits

- No password, keyboard-interactive, or hostbased authentication.
- No port forwarding, agent forwarding, X11 forwarding, or SSH certificates.
- Does not read `~/.ssh/config`; uses its own config file via `-F` / `--config` and refuses unsupported OpenSSH options.
- `noshor serve` is not a drop-in replacement for system `sshd` (single ordinary user only).
- `mlkem1024nistp384-sha384` has been verified between `noshor` client and `noshor serve` only, because OpenSSH 10.7 does not implement it yet.

## Development

Requires Blood `0.0.25` and Clang 16+.

```sh
blood pkg fetch
blood check --frozen
blood lint --frozen
blood test --release --frozen
blood build noshor.main -o ./noshor-bin --release --frozen
```

Further documentation:

- [docs/spec.md](docs/spec.md) — protocol specification locked against RFC 10042, `draft-ietf-sshm-composite-sigs-04`, and OpenSSH 10.7
- [docs/interop.md](docs/interop.md) — OpenSSH 10.7 interoperability matrix (`scripts/interop.sh`)
- [docs/hardening.md](docs/hardening.md) — fuzzing, constant-time audit, soak test, and binary allowlist check
- [docs/traceability.md](docs/traceability.md) — spec requirement ID to test traceability
- [docs/release-notes-0.1.0-rc1.md](docs/release-notes-0.1.0-rc1.md) — draft release notes for `v0.1.0-rc1`

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
