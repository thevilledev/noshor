# Run your first session on localhost

[Build noshor](../README.md#build), then paste this block into Bash from the repo root. Run it as a regular user with port `2222` free.

The server and client use separate keys. The client checks the server against the **local host public key**, not a fingerprint taken from the network.

```bash
(
  set -eu
  demo=$(mktemp -d)
  trap 'rm -rf "$demo"' EXIT

  ./noshor-bin serve init --host-key "$demo/host"
  ./noshor-bin key new -f "$demo/user"
  chmod 600 "$demo/user.pub"

  ./noshor-bin serve --listen 127.0.0.1 -p 2222 \
    --host-key "$demo/host" --authorized-keys "$demo/user.pub" &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || :; wait "$pid" || :; rm -rf "$demo"' EXIT
  sleep 1

  fp=$(./noshor-bin key show "$demo/host.pub" | awk '/^fingerprint: +SHA256:/ {print $2}')
  ./noshor-bin trust add --trust-file "$demo/known_hosts" \
    -p 2222 127.0.0.1 --fingerprint "$fp"

  ./noshor-bin --strict --trust-file "$demo/known_hosts" \
    -p 2222 -i "$demo/user" "$(id -un)@127.0.0.1" uname -srm
)
```

Look for your OS, kernel version and architecture among the server logs. The block stops the server and removes the temporary keys and trust file when it exits.

To keep a server running, follow [Run a server](server.md). To connect to another machine, follow [Connect to OpenSSH](client.md).
