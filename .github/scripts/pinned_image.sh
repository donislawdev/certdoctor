#!/usr/bin/env bash
#
# Prints the image a Dockerfile of ours names, after checking that it is named
# by a version tag and a digest. With the tag alone, whoever owns the tag
# decides what runs.
#
# Nothing builds those Dockerfiles. A FROM line is the form Dependabot can move:
# its docker ecosystem (see .github/dependabot.yml) proposes a newer tag
# together with that tag's digest.
#
# Usage: pinned_image.sh <Dockerfile> <image without its tag>
set -euo pipefail

dockerfile="${1:?pinned_image.sh needs the Dockerfile to read}"
image="${2:?pinned_image.sh needs the image the Dockerfile has to name}"

mapfile -t from < <(sed -n 's/^FROM[[:space:]][[:space:]]*//p' "$dockerfile")
pinned='^:v?[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$'
if [ "${#from[@]}" -ne 1 ] || [[ "${from[0]}" != "$image":* ]] || [[ ! "${from[0]#"$image"}" =~ $pinned ]]; then
  echo "::error::$dockerfile has to hold one FROM line naming $image by a version tag and a sha256 digest. It holds: ${from[*]:-no FROM line}" >&2
  exit 1
fi
echo "${from[0]}"
