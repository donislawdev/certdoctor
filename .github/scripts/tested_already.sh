#!/usr/bin/env bash
#
# Says whether ci.yml already tested the files of this commit on main, in the
# pull request it was merged from. A squash of an up to date branch gives main
# the very files the pull request had, and testing them a second time held the
# machines the next change was waiting for.
#
# The answer is tested=true in GITHUB_OUTPUT only when all of this holds:
#   - the commit did not touch the file with the version. A release asks for a
#     full run on its own commit (tested_commit.sh), so that one always gets it
#   - main holds this week's caches for these dependencies, which nothing but a
#     full run on main writes (.github/actions/go/action.yml)
#   - the pull request's own last commit has the same tree, file for file
#   - ci.yml passed on that commit
#
# Anything else is tested=false, a question GitHub did not answer included: a
# full run costs minutes, and a wrong yes costs a main nobody tested.
#
# Written for bash 3.2, the bash of macOS, where the tests run this too.
#
# Usage: tested_already.sh <hash of go.mod and go.sum, as the cache keys have it>
set -euo pipefail

modules="${1:?tested_already.sh needs the hash the cache keys carry}"
repo="${GITHUB_REPOSITORY:?}"
sha="${GITHUB_SHA:?}"

answer() {
  local tested="$1" why="$2"
  echo "$why"
  echo "tested=$tested" >> "${GITHUB_OUTPUT:?}"
  exit 0
}
everything() {
  local why="$1"
  answer false "Everything runs: $why."
}

git diff --quiet HEAD^ HEAD -- certdoctor.go ||
  everything "certdoctor.go changed, and a release needs a full run on the commit that names its version"

week="$(date -u +%G-%V)"
for job in tests-Linux-X64 tests-Windows-X64 checks-Linux-X64; do
  key="go-${job}-${modules}-${week}"
  held="$(gh api "repos/$repo/actions/caches?ref=refs/heads/main&key=$key" --jq .total_count)" ||
    everything "GitHub did not say whether main holds the cache $key"
  [ "$held" -gt 0 ] 2>/dev/null || everything "main does not hold the cache $key yet"
done

head="$(gh api "repos/$repo/commits/$sha/pulls" \
  --jq "[.[] | select(.merge_commit_sha == \"$sha\" and .merged_at != null)][0].head.sha // empty")" ||
  everything "GitHub did not say which pull request this commit came from"
[ -n "$head" ] || everything "no pull request was merged as this commit"

here="$(git rev-parse 'HEAD^{tree}')"
there="$(gh api "repos/$repo/git/commits/$head" --jq .tree.sha)" ||
  everything "GitHub did not say what files the pull request had"
[ "$here" = "$there" ] || everything "these are not the files the pull request had, because main had moved on"

verdict="$(gh api "repos/$repo/actions/workflows/ci.yml/runs?head_sha=$head&event=pull_request&per_page=1" \
  --jq '.workflow_runs[0].conclusion // "none"')" ||
  everything "GitHub did not say how ci ended on the pull request"
[ "$verdict" = success ] || everything "ci on the pull request ended with: $verdict"

answer true "Nothing is left to test: ci passed on $head, and it has the same files."
