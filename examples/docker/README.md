# OpenSSH 10.7 → noshor in Docker

From the repo root, run this in a POSIX shell with Docker and BuildKit enabled for Linux containers.

```sh
./examples/docker/run.sh
```

The first run builds the client from the [OpenSSH 10.7p2 release](https://www.openssh.com/releasenotes.html) with a pinned SHA-256 checksum and pulls `ghcr.io/thevilledev/noshor:v0.1.0-rc2`. Docker caches the build for later runs.

Look for these lines in the verbose SSH output (abridged).

```text
OpenSSH_10.7p2
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-mldsa87-p384
debug1: kex: server->client cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
Hello from noshor
debug1: Exit status 0
```

The two containers share an isolated loopback interface. The server listens on `127.0.0.1:2222` inside it. Each container generates a fresh key pair in its own tmpfs. The script copies only public keys between containers and pins the server key in the client’s temporary `known_hosts` before connecting. It removes both containers on exit. Your SSH files and host ports stay untouched.
