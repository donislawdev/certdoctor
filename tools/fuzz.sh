#!/usr/bin/env bash
# Searches for an input that breaks a promise, in every fuzz test of the module.
#
#   tools/fuzz.sh 10          every target, ten seconds each
#   tools/fuzz.sh 240 0/4     the first of four parts, for four machines at once
#   tools/fuzz.sh --canary    whether this script can see a broken promise at all
#
# WHY A SCRIPT WHEN go test RUNS THE FUZZ TESTS ALREADY. go test runs the seeds:
# the inputs somebody thought of, and the ones a search has found before. Only
# -fuzz looks for new ones, and it takes one target of one package at a time.
#
# THE TARGETS ARE FOUND, NOT LISTED. A list here would be one more thing to
# remember beside a new target, and forgetting it would look like a pass.
#
# A PART TAKES WHOLE PACKAGES, BY THE NAME OF EACH. A package is compiled once
# whatever number of targets it holds, and a package stays in its part when
# another is added, so the inputs kept from one run to the next stay beside the
# machine that uses them.
set -euo pipefail

fail() { echo "fuzz: $*" >&2; exit 2; }

# targets prints "package-directory target", one to a line.
targets() {
  find . -name '*_test.go' -not -path './.git/*' -not -path '*/testdata/*' -not -path './internal_tools/*' \
      -exec grep -Eo '^func Fuzz[A-Za-z0-9_]*' /dev/null {} + |
    sed -E 's#^(\./)?(.*)/[^/]+_test\.go:func (Fuzz.*)$#./\2 \3#' | sort -u
}

in_part() { # package, part, parts
  [ "$(($(printf '%s' "$1" | cksum | cut -d' ' -f1) % $3))" = "$2" ]
}

# search runs one target and says how many inputs it tried. A target that tried
# none is a failure: it proves nothing and would read as a pass.
#
# SHORTENING AN INPUT IS HELD TO 200 TRIES. Go gives it up to a minute by
# default, for every input that reaches new code and not only for one that
# breaks something, and searches nothing meanwhile. Measured 2026-12-22 with ten
# seconds on the certificate rules: 5 new paths as it comes, 227 held to 200.
search() { # package, target, seconds
  local out code=0 tried
  out=$(go test -run '^$' -fuzz "^$2\$" -fuzztime "${3}s" -fuzzminimizetime 200x "$1" 2>&1) || code=$?
  tried=$(printf '%s\n' "$out" | sed -nE 's/^fuzz: elapsed: .*execs: ([0-9]+) .*/\1/p' | tail -1)
  if [ "$code" = 0 ] && [ "${tried:-0}" -gt 0 ]; then
    printf '  ok    %-44s %-58s %10s inputs\n' "$1" "$2" "$tried"
    return 0
  fi
  printf '  FAIL  %-44s %-58s %10s inputs\n' "$1" "$2" "${tried:-0}"
  printf '%s\n' "$out" | tail -n 60
  [ "$code" != 0 ] || echo "nothing broke, and nothing new was tried either: ${3} s went on starting and on the inputs already known"
  return 1
}

# found prints the inputs that broke something, in the form go test reads, so a
# log is enough to add one to the repository.
found() {
  local file
  git ls-files --others --exclude-standard -- '*testdata/fuzz/*' 2>/dev/null | while read -r file; do
    echo "--- the input that did it, to be committed as $file with the fix:"
    head -c 20000 "$file"
  done
}

run() { # seconds, part, parts
  local package target total=0 broken=0 here
  here=$(targets)
  [ -n "$here" ] || fail "no fuzz test was found, so nothing was searched"
  while read -r package target; do
    in_part "$package" "$2" "$3" || continue
    total=$((total + 1))
    search "$package" "$target" "$1" || broken=$((broken + 1))
  done <<<"$here"
  echo "fuzz: $total of $(wc -l <<<"$here" | tr -d ' ') targets in part $2/$3, $1 s each, $broken broken"
  [ "$total" -gt 0 ] || fail "part $2/$3 holds no target, so nothing was searched"
  if [ "$broken" -gt 0 ]; then
    found
    return 1
  fi
}

# canary plants a module of its own with a promise that breaks on the first
# longer input and one that holds, and wants the first reported and only that.
canary() {
  local script out code=0
  script=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  planted=$(mktemp -d) # not local: the trap runs after this function is gone
  trap 'cd / && rm -rf "$planted"' EXIT
  mkdir -p "$planted/planted" "$planted/empty"
  cd "$planted"
  git init -q .
  printf 'module planted\n\ngo 1.27\n' >go.mod
  {
    printf 'package planted\n\nimport "testing"\n\n'
    printf 'func FuzzBroken(f *testing.F) {\n\tf.Add("")\n\tf.Fuzz(func(t *testing.T, s string) {\n'
    printf '\t\tif len(s) > 2 {\n\t\t\tt.Fatal("a promise that does not hold")\n\t\t}\n\t})\n}\n\n'
    printf 'func FuzzHolds(f *testing.F) {\n\tf.Add("")\n\tf.Fuzz(func(t *testing.T, s string) {})\n}\n'
  } >planted/planted_test.go
  out=$(bash "$script" 3 2>&1) || code=$?
  [ "$code" = 1 ] || { printf '%s\n' "$out"; fail "the canary: a broken promise ended with code $code, want 1"; }
  grep -q 'FAIL .*FuzzBroken' <<<"$out" || { printf '%s\n' "$out"; fail "the canary: the broken promise was not named"; }
  grep -q 'ok .*FuzzHolds' <<<"$out" || { printf '%s\n' "$out"; fail "the canary: the promise that holds was not searched"; }
  grep -q 'to be committed as planted/testdata/fuzz/FuzzBroken/' <<<"$out" ||
    { printf '%s\n' "$out"; fail "the canary: the input that broke it was not printed"; }
  cd empty
  code=0
  bash "$script" 3 >/dev/null 2>&1 || code=$?
  [ "$code" = 2 ] || fail "the canary: a tree without fuzz tests ended with code $code, want 2"
  echo "fuzz: the canary was seen"
}

case "${1:-}" in
  --canary) canary ;;
  '' | *[!0-9]*) fail "usage: tools/fuzz.sh <seconds for each target> [<part>/<parts>], or --canary" ;;
  *)
    part=${2:-0/1}
    [[ $part =~ ^([0-9]+)/([1-9][0-9]*)$ ]] || fail "a part is written as 0/4, not $part"
    run "$1" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    ;;
esac
