#!/usr/bin/env bash
# Reject an empty scratch inventory or one generated for the wrong platform.
set -euo pipefail
jq -er --arg arch "${1:?Expected amd64 or arm64}" '
    select(.spdxVersion == "SPDX-2.3" and .SPDXID == "SPDXRef-DOCUMENT")
    | [.packages[] | select(.versionInfo != null and .versionInfo != "")
     | select(any(.externalRefs[]?;
         .referenceType == "purl" and (.referenceLocator | startswith("pkg:deb/ubuntu/")
         and test("[?&]arch=" + $arch + "(&|$)")))) | .name] as $packages
    | (["dash", "libc6"] - $packages) as $missing
    | if ($missing | length) > 0 then error("Missing \($arch) SBOM packages: \($missing | join(", "))")
      else $packages[] end
'
