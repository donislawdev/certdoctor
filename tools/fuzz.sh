#!/usr/bin/env bash
# Searches for an input that breaks a promise, in every fuzz test of the module.
#
#   tools/fuzz.sh 10          every target, ten seconds each
#   tools/fuzz.sh 240 0/4     the first of four parts, for four machines at once
#   tools/fuzz.sh 10 --since  the targets that reach what changed since HEAD^1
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

# package_of prints the package a file belongs to: the nearest directory above it
# that holds Go code, so what lies in testdata belongs to the tests that read it.
package_of() { # module; paths on stdin
  local dir
  while read -r dir; do
    dir=$(dirname "$dir")
    while [ "$dir" != . ] && ! compgen -G "$dir/*.go" >/dev/null; do dir=$(dirname "$dir"); done
    [ "$dir" = . ] && printf '%s\n' "$1" || printf '%s\n' "$1/$dir"
  done | sort -u
}

# reached keeps the targets built, their tests included, from something that
# differs between HEAD^1 and HEAD. A target that reaches nothing of the change is
# on this commit what it was on the one before, and that one is searched twice a
# week for far longer. A change to the dependencies, or to this script, reaches
# all of them.
#
# Every command here that can fail says so itself. Bash does not stop a command
# substitution at the first failure, and a list go could not make would read as a
# target the change does not reach.
reached() { # targets on stdin
  local files changed module package target from last='' keep=''
  files=$(git diff --name-only HEAD^1 HEAD --) || fail "git cannot say what differs from HEAD^1"
  if grep -qxE 'go\.(mod|sum)|tools/fuzz\.sh|\.github/workflows/fuzz\.yml' <<<"$files"; then
    cat
    return
  fi
  module=$(go list -m) || fail "go cannot name the module"
  changed=$(package_of "$module" <<<"$files")
  while read -r package target; do
    if [ "$package" != "$last" ]; then
      last=$package
      from=$(go list -deps -test -f '{{if .Module}}{{if .Module.Main}}{{.ImportPath}}{{end}}{{end}}' "$package") ||
        fail "go cannot say what $package is built from"
      keep=$(sed 's/ .*//' <<<"$from" | grep -Fxf <(printf '%s\n' "$changed") || true)
    fi
    if [ -n "$keep" ]; then printf '%s %s\n' "$package" "$target"; fi
  done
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

run() { # seconds, part, parts, and anything at all to search only what changed
  local package target total=0 broken=0 all here
  all=$(targets)
  [ -n "$all" ] || fail "no fuzz test was found, so nothing was searched"
  here=$all
  if [ -n "${4:-}" ]; then
    here=$(reached <<<"$all")
    echo "fuzz: the change since HEAD^1 reaches $(grep -c . <<<"$here" || true) of $(wc -l <<<"$all" | tr -d ' ') targets"
    [ -n "$here" ] || return 0
  fi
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
# Then it changes what one of the two packages is built from, and wants that one
# searched and the other left.
commit() {
  git add -A
  git -c user.name=canary -c user.email=canary@example.com -c commit.gpgsign=false commit -qm planted
}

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
  mkdir -p read apart
  printf 'package read\n' >read/read.go
  printf 'package planted\n\nimport _ "planted/read"\n' >planted/planted.go
  printf 'package apart\n\nimport "testing"\n\nfunc FuzzApart(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) {})\n}\n' >apart/apart_test.go
  commit
  out=$(bash "$script" 3 2>&1) || code=$?
  [ "$code" = 1 ] || { printf '%s\n' "$out"; fail "the canary: a broken promise ended with code $code, want 1"; }
  grep -q 'FAIL .*FuzzBroken' <<<"$out" || { printf '%s\n' "$out"; fail "the canary: the broken promise was not named"; }
  grep -q 'ok .*FuzzHolds' <<<"$out" || { printf '%s\n' "$out"; fail "the canary: the promise that holds was not searched"; }
  grep -q 'to be committed as planted/testdata/fuzz/FuzzBroken/' <<<"$out" ||
    { printf '%s\n' "$out"; fail "the canary: the input that broke it was not printed"; }
  printf 'package read\n\nvar changed bool\n' >read/read.go
  commit
  out=$(bash "$script" 1 --since 2>&1) || true
  grep -q 'reaches 2 of 3 targets' <<<"$out" && ! grep -q 'FuzzApart' <<<"$out" && grep -q 'FuzzHolds' <<<"$out" ||
    { printf '%s\n' "$out"; fail "the canary: a change to what one package is built from did not search that package alone"; }
  printf 'nothing reads this\n' >empty/note.txt
  commit
  code=0
  out=$(bash "$script" 1 --since 2>&1) || code=$?
  [ "$code" = 0 ] && grep -q 'reaches 0 of 3 targets' <<<"$out" ||
    { printf '%s\n' "$out"; fail "the canary: a change no target reads ended with code $code, want 0 and no target"; }
  printf 'package apart\n\nimport _ "planted/nowhere"\n' >apart/apart.go
  commit
  code=0
  out=$(bash "$script" 1 --since 2>&1) || code=$?
  [ "$code" = 2 ] && grep -q 'cannot say what ./apart is built from' <<<"$out" ||
    { printf '%s\n' "$out"; fail "the canary: a package go cannot read ended with code $code, want 2 and its name"; }
  cd empty
  code=0
  bash "$script" 3 >/dev/null 2>&1 || code=$?
  [ "$code" = 2 ] || fail "the canary: a tree without fuzz tests ended with code $code, want 2"
  echo "fuzz: the canary was seen"
}

case "${1:-}" in
  --canary) canary ;;
  '' | *[!0-9]*) fail "usage: tools/fuzz.sh <seconds for each target> [<part>/<parts> or --since], or --canary" ;;
  *)
    if [ "${2:-}" = --since ]; then
      run "$1" 0 1 since
      exit
    fi
    part=${2:-0/1}
    [[ $part =~ ^([0-9]+)/([1-9][0-9]*)$ ]] || fail "a part is written as 0/4, not $part"
    run "$1" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    ;;
esac
