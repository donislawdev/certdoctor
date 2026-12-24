#!/usr/bin/env bash
#
# Refuses a release of a commit that was not tested in full. ci.yml passing is
# not enough to say so: on main it passes without running a test when the pull
# request before it tested the same files (tested_already.sh). So this looks
# for a run in which each of the jobs below passed, and for a green run on
# macOS, which is a workflow of its own.
#
# Asked BY NAME rather than as "were all the checks green". A query for every
# check answers about whatever happened to report, so a job that never ran reads
# exactly like one that passed.
#
# Written for bash 3.2, the bash of macOS, where the tests run this too.
#
# Usage: tested_commit.sh <full commit id>
set -euo pipefail

sha="${1:?tested_commit.sh needs the commit}"
repo="${GITHUB_REPOSITORY:?}"

jobs="test (ubuntu-latest)
test (windows-latest)
linters and known vulnerabilities
semgrep"

# The green runs of one workflow on this commit. Not those of a pull request:
# they test the commit merged into main as main was that day. A question GitHub
# did not answer counts as no run, so what to start is said all the same.
green() {
  local workflow="$1"
  gh api "repos/$repo/actions/workflows/$workflow/runs?head_sha=$sha&status=success&per_page=30" \
    --jq '.workflow_runs[] | select(.event != "pull_request") | .id'
}

refused=0
full=""
runs="$(green ci.yml)" || runs=""
for run in $runs; do
  passed="$(gh api "repos/$repo/actions/runs/$run/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion == "success") | .name')" || passed=""
  missing=0
  while IFS= read -r job; do
    grep -Fxq -- "$job" <<<"$passed" || missing=1
  done <<<"$jobs"
  if [ "$missing" -eq 0 ]; then
    full="$run"
    break
  fi
done
if [ -n "$full" ]; then
  echo "ci tested this commit in full: run $full"
else
  echo "::error::No run of ci tested $sha in full. Start one with: gh workflow run ci.yml --ref main"
  refused=1
fi

mac="$(green macos.yml)" || mac=""
if [ -n "$mac" ]; then
  echo "macOS passed on this commit: run ${mac%%$'\n'*}"
else
  echo "::error::No run on macOS passed on $sha. Start one with: gh workflow run macos.yml --ref main"
  refused=1
fi

[ "$refused" -eq 0 ] || echo "Wait for what is missing, and run this workflow again only then."
exit "$refused"
