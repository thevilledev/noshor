#!/usr/bin/env bash
# Stage the native Linux runtime. The publishing job only assembles layers.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "Unsupported architecture" >&2; exit 1 ;;
esac

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
install -Dm755 noshor-bin "$root/usr/bin/noshor"
# serve uses /bin/sh for both PTY and non-PTY commands.
install -Dm755 /bin/dash "$root/bin/sh"
echo dash > "$root/packages"
ldd noshor-bin /bin/dash | awk '$2 == "=>" {print $3} $1 ~ /^\// && NF > 1 {print $1}' |
    sort -u | while read -r lib; do
        install -Dm755 "$lib" "$root$lib"
        # On merged-/usr systems the loader's /lib path can be a dpkg diversion.
        canonical=$(realpath "$lib")
        owner=$(dpkg-query -S "$canonical" 2>/dev/null || dpkg-query -S "$lib")
        echo "${owner%%: *}" >> "$root/packages"
    done

# Give image scanners the distro and package versions for just the shipped runtime.
install -Dm644 /etc/os-release "$root/etc/os-release"
mkdir -p "$root/var/lib/dpkg"
sort -u "$root/packages" | xargs dpkg-query -s > "$root/var/lib/dpkg/status"
install -Dm644 -t "$root/usr/share/doc/noshor" LICENSE NOTICE
cp -L --parents /usr/share/doc/{dash,libc6}/copyright \
    /usr/share/common-licenses/{GPL-2,LGPL-2.1} "$root"

mkdir -p "$root/etc" "$root/home/noshor" dist
echo 'noshor:x:65532:65532:noshor:/home/noshor:/bin/sh' > "$root/etc/passwd"
echo 'noshor:x:65532:' > "$root/etc/group"
archive="dist/rootfs-$arch.tar"
(cd "$root" && tar --owner=0 --group=0 -cf - bin etc lib* usr var) > "$archive"
tar --owner=65532 --group=65532 -rf "$archive" -C "$root" home/noshor
