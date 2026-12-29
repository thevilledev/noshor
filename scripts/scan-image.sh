#!/usr/bin/env bash
# Scan the locally built scratch image, including the Ubuntu runtime copied into it.
set -euo pipefail
image=${1:?Usage: scan-image.sh IMAGE}
arch=$(dpkg --print-architecture)
version=0.124.0
case "$arch" in
    amd64) sha=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe ;;
    arm64) sha=aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145 ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
url="https://github.com/anchore/grype/releases/download/v$version/grype_${version}_linux_$arch.tar.gz"
curl --retry 3 -fsSL "$url" -o grype.tar.gz
echo "$sha  grype.tar.gz" | sha256sum -c -
tar -xzf grype.tar.gz grype

./grype "docker:$image" --fail-on high -o table -o cyclonedx-json=report.json

# CycloneDX includes packages even when they have no known vulnerabilities.
jq -er '
    [.components[]? | select(.purl? | strings | startswith("pkg:deb/ubuntu/"))] as $packages
    | (["dash", "libc6"] - [$packages[] | select(.version != null and .version != "") | .name]) as $missing
    | if $missing == [] then $packages[].purl
      else error("Grype missed required Ubuntu packages: \($missing | join(", "))")
      end
' report.json
