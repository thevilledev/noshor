# noshor

An SSH client and server written in Blood. One binary runs commands, opens shells, copies files over SFTP and manages keys.

Every connection uses hybrid post-quantum key exchange, including with stock OpenSSH 10.7. Identity protection depends on the [keys you use](docs/compatibility.md).

> **Release candidate:** No independent external security or cryptographic review has been done. See [Security](SECURITY.md).

## Build

Prefer a prebuilt binary or container? See [Linux releases and GHCR](docs/releases.md).

From the repo root, with [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) and Clang 16+:

```sh
blood pkg fetch
blood build noshor.main -o ./noshor-bin --release --frozen
./noshor-bin --help
```

## Try it

**No server handy?** [Try OpenSSH 10.7 with noshor in Docker](examples/docker/) or [run a local session](docs/local-session.md). Both use temporary keys.

**Already have a server?** Replace `server.example` with its hostname. This checks compatibility without logging in or saving the host key.

```sh
./noshor-bin probe server.example
```

Example from OpenSSH 10.7 (abridged):

```text
key exchange   mlkem768x25519-sha256     post-quantum
host key       ssh-mldsa87-p384          post-quantum
cipher         aes256-gcm                ok
```

Next, [verify the host fingerprint and sign in](docs/client.md). noshor refuses unknown or changed host keys instead of asking you to accept them.

## Guides

| Task | Guide |
| --- | --- |
| Connect to OpenSSH or copy files | [Keys, ssh-agent and SFTP](docs/client.md) |
| Accept connections as my own user | [Run a server](docs/server.md) |
| Understand what’s post-quantum | [Compatibility and handshake](docs/compatibility.md) |
| Work on noshor | [Development and test suites](docs/development.md) |

[Releases](https://github.com/thevilledev/noshor/releases) · [Apache 2.0](LICENSE) · [Notice](NOTICE)
