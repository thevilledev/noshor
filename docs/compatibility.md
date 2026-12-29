# Which servers can I use?

Run `./noshor-bin probe server.example` from the [repo root](../README.md#build) to check what a server actually offers. A compatible handshake still requires a trusted host key and an authorized user key to log in.

| Server | Default client | `--strict` client |
| --- | --- | --- |
| noshor with its default host key | Yes | Yes |
| OpenSSH 10.7 with default keys | Yes | No |
| OpenSSH 9.9–10.6 with hybrid ML-KEM exchange and a P-384 host key | Yes, with a P-384 user key | No |
| OpenSSH 9.9–10.6 without a supported host key | No | No |
| OpenSSH before 9.9 | No | No |

On an upgraded OpenSSH 10.7 server, an administrator can generate missing default host keys with `sudo ssh-keygen -A`. This does not replace existing host keys. Check the server configuration and reload `sshd` as needed.

## What’s post-quantum?

The name **noshor** refers to Shor’s algorithm, which could break classical public-key systems on a sufficiently powerful quantum computer.

- **Recorded traffic:** Every session combines ML-KEM with a classical exchange to protect against later decryption. The client refuses classical-only exchange.
- **Identity:** Host and user keys are separate choices. `ssh-mldsa87-p384` is hybrid. `ecdsa-sha2-nistp384` is classical.

`--strict` requires hybrid keys for both identities **and** `mlkem1024nistp384-sha384` for key exchange. That exchange has only been tested between noshor peers. OpenSSH 10.7 uses `mlkem768x25519-sha256` with noshor, so it works without `--strict`.

The only cipher is `aes256-gcm@openssh.com`. There’s no compression, password or keyboard-interactive login, host-based authentication, SSH certificate support, or port, agent or X11 forwarding.

## Example: OpenSSH 10.7

```text
$ ./noshor-bin probe -p 2222 server.example
key exchange   mlkem768x25519-sha256     post-quantum
host key       ssh-mldsa87-p384          post-quantum
cipher         aes256-gcm                ok
fingerprint    SHA256:XDyiI2HmU87UtFUQetZX8TOXohlHcp2WkFaj7W+v4Q4
fingerprint    SHA384:9MhmsBSuUbTF8cWuRW21Ewbj+8jat7kGuw917jLgd0SIq7Njv0ci+a6NpjtJmfqO
trust          host key is not trusted yet
result         ready for noshor. --strict needs ML-KEM-1024, which this server does not offer.
```

Use [your own verified fingerprint](client.md#1-verify-the-server), not the example above. See the [interoperability tests](interop.md) for the combinations tested in both directions.

## Handshake and session

![SSH handshake from algorithm selection through authentication](handshake.svg)

![A noshor session against OpenSSH 10.7](session-capture.svg)
