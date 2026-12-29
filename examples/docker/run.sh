#!/bin/sh
set -eu

echo 'Building the OpenSSH 10.7 client...'
client_image=$(docker build --load -q "$(dirname "$0")")
server_image=ghcr.io/thevilledev/noshor:v0.1.0-rc2@sha256:91493a2739800227bbe8f00d5e8f95530543d1cae112536bb8d42a2a4119ed80

client=
server=
cleanup() {
    if [ -n "$server" ]; then docker rm -f "$server" >/dev/null || :; fi
    if [ -n "$client" ]; then docker rm -f "$client" >/dev/null || :; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Share only a loopback network. Each container keeps its own private key in RAM.
client=$(docker run -d --network none --tmpfs /tmp "$client_image" sleep 300)
docker exec "$client" ssh -V
docker exec "$client" ssh-keygen -q -t mldsa87-p384 -N '' -f /tmp/user
user_key=$(docker exec "$client" cat /tmp/user.pub)

server=$(docker run -d --network "container:$client" --tmpfs /tmp \
    --entrypoint /bin/sh "$server_image" -ec '
        umask 077
        printf "%s\n" "$1" > /tmp/authorized_keys
        noshor serve init --host-key /tmp/host
        exec noshor serve --listen 127.0.0.1 -p 2222 \
            --host-key /tmp/host --authorized-keys /tmp/authorized_keys
    ' sh "$user_key")

# Read the host public key directly from the server container before connecting.
attempts=10
until host_key=$(docker exec "$server" /bin/sh -ec '
    read -r key < /tmp/host.pub
    printf "%s\n" "$key"
' 2>/dev/null); do
    if [ "$attempts" -eq 0 ]; then
        docker logs "$server"
        exit 1
    fi
    attempts=$((attempts - 1))
    sleep 1
done

printf '[127.0.0.1]:2222 %s\n' "$host_key" | docker exec -i "$client" sh -c 'cat > /tmp/known_hosts'
docker exec "$client" ssh -v -F none -p 2222 -i /tmp/user \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectionAttempts=5 -o ConnectTimeout=10 \
    -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/known_hosts \
    noshor@127.0.0.1 'echo "Hello from noshor"'
