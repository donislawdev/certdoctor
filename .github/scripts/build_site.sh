#!/usr/bin/env bash
#
# Builds the website under web/ into the directory given, with the Hugo this
# repository pins. Run it from the root of the checkout. Needs Docker.
#
# Hugo runs from the image on the FROM line of .github/hugo/Dockerfile, named
# there by tag and digest, and Dependabot moves both. The container runs:
#
#   - with no network. The build reads this checkout and nothing else, so a
#     page that came to want something from another host fails here rather
#     than pulling it in quietly.
#   - as the account running this script, so it can write the pages into a
#     directory that account owns, and web/ is left with files it can remove.
#   - with hugo as its entry point. The image's own entry point first runs
#     npm install when it finds a package.json, which this site has no use for.
#
# The build refuses on any warning, a missing translation or a deprecation
# included, so a Hugo release that changes what this site relies on stops here
# rather than in front of a reader. web/README.md says what else it refuses.
#
# Usage: build_site.sh <destination>
set -euo pipefail

destination="${1:?build_site.sh needs the directory to write the pages to}"
dockerfile=".github/hugo/Dockerfile"

# One FROM line, naming the image by a version tag and a digest. With the tag
# alone, whoever owns the tag decides what runs.
mapfile -t from < <(sed -n 's/^FROM[[:space:]][[:space:]]*//p' "$dockerfile")
pattern='^ghcr\.io/gohugoio/hugo:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$'
if [ "${#from[@]}" -ne 1 ] || [[ ! "${from[0]}" =~ $pattern ]]; then
  echo "::error::$dockerfile has to hold one FROM line naming ghcr.io/gohugoio/hugo by a version tag and a sha256 digest. It holds: ${from[*]:-no FROM line}"
  exit 1
fi
image="${from[0]}"

mkdir -p -- "$destination"
destination=$(cd -- "$destination" && pwd)
echo "build_site: $image"
docker run --rm --network none \
  --user "$(id -u):$(id -g)" \
  --env HOME=/tmp --env HUGO_CACHEDIR=/tmp/hugo-cache \
  --volume "$PWD:/project" --volume "$destination:/public" \
  --workdir /project/web \
  --entrypoint hugo \
  "$image" --printI18nWarnings --panicOnWarning --destination /public
