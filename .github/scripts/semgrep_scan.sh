#!/usr/bin/env bash
#
# Reads the checkout with semgrep's public rule set and writes its JSON report
# to the file given. Run it from the root of the checkout. Needs Docker, and the
# network, because the rules come from semgrep's registry.
#
# It does not say whether the tree is clean. .github/scripts/semgrep_gate.py
# reads the report and decides, for the reasons that file gives.
#
# semgrep runs from the image on the FROM line of .github/semgrep/Dockerfile, as
# the account that started this script rather than as root, and with the
# checkout mounted read only. Git inside the container is told that it may read
# a checkout another account owns: semgrep asks git which files there are, and
# git otherwise refuses to answer.
#
#   - No account and no token. p/default is fetched anonymously, used here, and
#     never carried in this repository, because the Semgrep Rules License allows
#     the first and forbids the second.
#   - No --error and no --severity: the scan reports and the gate decides.
#     --severity knows INFO, WARNING and ERROR only, while registry rules also
#     carry HIGH and CRITICAL, so a gate built on that flag would ignore exactly
#     the severities it was asked to block.
#   - Metrics are off. This repository sends no telemetry about its own source
#     anywhere, which is the promise the program itself makes.
#
# A finding settled once carries a nosemgrep comment at its line with the reason
# beside it, rather than an exclusion here, so the rule keeps watching every
# line nobody has read yet.
#
# Usage: semgrep_scan.sh <report.json>
set -euo pipefail

report="${1:?semgrep_scan.sh needs the file to write the report to}"
image=$(bash .github/scripts/pinned_image.sh .github/semgrep/Dockerfile semgrep/semgrep)

echo "semgrep_scan: $image"
docker run --rm \
  --user "$(id -u):$(id -g)" --env HOME=/tmp \
  --volume "$PWD:/src:ro" --workdir /src \
  --env GIT_CONFIG_COUNT=1 \
  --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/src \
  "$image" \
  semgrep scan --config p/default --metrics=off --oss-only --json --quiet > "$report"
echo "semgrep_scan: $(wc -c < "$report") bytes of report in $report"
