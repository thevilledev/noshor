# Run a server

`noshor serve` accepts logins only as the user who started it. It refuses to run as root. It’s not a replacement for a multi-user system `sshd`.

For a one-off test, try the [local session](local-session.md) instead.

## First run

After [building noshor](../README.md#build), create a host key once. Keep the private file on the server. Share its fingerprint with clients over a trusted channel.

```sh
mkdir -p ~/.config/noshor
./noshor-bin serve init --host-key ~/.config/noshor/host_key
./noshor-bin key show ~/.config/noshor/host_key.pub
```

Save the [client’s public key](client.md#2-create-a-user-key) as `client.pub` in the current directory. Only authorize keys you trust to run commands as your account.

```sh
cat client.pub >> ~/.config/noshor/authorized_keys
chmod 600 ~/.config/noshor/authorized_keys
```

## Start listening

```sh
./noshor-bin serve --host-key ~/.config/noshor/host_key \
  --authorized-keys ~/.config/noshor/authorized_keys
```

The default address is `127.0.0.1:2222`. In another terminal, run `./noshor-bin probe -p 2222 127.0.0.1`. Press Ctrl-C in the server terminal to stop it.

| Option | When to use it |
| --- | --- |
| `--listen ADDR -p PORT` | Change the bind address or port. Non-loopback addresses can expose your account to the network. |
| `--sftp-root DIR` | Enable SFTP under an existing directory. This restricts SFTP paths, **not** shell commands. |
| `--strict` | Require ML-KEM-1024 and hybrid identity keys. [OpenSSH 10.7 cannot connect in this mode](compatibility.md). |

See `./noshor-bin serve --help` for connection limits and timeouts. Read the [security notes](../SECURITY.md) before allowing remote access.
