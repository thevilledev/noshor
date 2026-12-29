# Linux releases

The [release workflow](../.github/workflows/release.yml) builds for `amd64` (x86-64) and `arm64` (AArch64) on Ubuntu 24.04. Releases before this workflow, including `v0.1.0-rc1`, are source-only.

## Download a binary

Choose a tag with binary assets on [GitHub Releases](https://github.com/thevilledev/noshor/releases). Set `TAG` to that tag and `ARCH` to `amd64` or `arm64`. The binaries dynamically link glibc.

```sh
archive="noshor-linux-${ARCH}.tar.gz"
gh release download "$TAG" --repo thevilledev/noshor -p "$archive" -p "$archive.sha256"
sha256sum -c "$archive.sha256"
tar -xzf "$archive" noshor
./noshor version
```

Run this in an empty directory: `noshor` is a source directory in the repo.

## Run the container

Use the same tag, including the `v`. Docker selects the architecture.

```sh
image="ghcr.io/thevilledev/noshor:$TAG"
docker run --rm --read-only "$image" version
docker run --rm --read-only "$image" probe server.example
```

The image runs as `noshor` (UID/GID `65532`). It contains the binary, its runtime libraries and `/bin/sh` for server commands, but no package manager or standard command suite. Mount data under `/home/noshor` if it should persist. Keep private keys at mode `0600` and readable by the container user.

To build locally on Ubuntu after [compiling noshor](../README.md#build):

```sh
scripts/package-image.sh
docker build -f Dockerfile -t noshor:local dist
docker run --rm noshor:local version
```

## Publish a release

Run **Actions → Release → Run workflow** for a build-only rehearsal. Pull requests changing release packaging also run the native builds and container smoke tests without publishing.

Push a new `vMAJOR.MINOR.PATCH` tag to publish after both builds pass. The workflow creates a GitHub release or updates its assets, and pushes the matching GHCR tag. **A matching draft is published** after the assets upload. A suffix such as `-rc2` marks a prerelease and leaves `latest` unchanged. Only stable tags update `latest`.

The publishing job uses `GITHUB_TOKEN` with `contents: write` and `packages: write`. After the first push, check the package visibility in GitHub Packages; new packages default to private.
