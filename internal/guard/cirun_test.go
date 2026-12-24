package guard

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// When the tests may be left out, and what a release asks for because of it.
// A merge gives main the files the pull request had, and ci.yml then passes on
// main without running a test. Nothing turns red when that goes wrong: a main
// nobody tested looks like one that passed, and so does a release made from it.

const (
	testedAlready = ".github/scripts/tested_already.sh"
	testedCommit  = ".github/scripts/tested_commit.sh"
	// unlessTested is the condition of every job a tested commit skips. Not
	// "when the plan asked for it": the plan does not run on a pull request, and
	// one that failed has asked for nothing either.
	unlessTested = "    if: ${{ !cancelled() && needs.plan.outputs.tested != 'true' }}\n"
	planJob      = "plan"
)

// TestNothingIsLeftUntestedWithoutBeingAskedFor ties the two scripts to the
// jobs of ci.yml: every job waits for the plan and runs unless it said no, a
// release asks for each of them by name, and the plan asks for the cache of
// each, because only a full run on main writes those.
func TestNothingIsLeftUntestedWithoutBeingAskedFor(t *testing.T) {
	root := moduleRoot(t)
	files := map[string]string{}
	for _, rel := range []string{ciWorkflow, testedAlready, testedCommit} {
		files[rel] = readRel(t, root, rel)
	}
	requireNoViolations(t, checkPlan(files), "what main may leave out")
}

func TestThePlanGuardCanFail(t *testing.T) {
	job := func(id, name, runner, cache string) string {
		return "  " + id + ":\n    name: " + name + "\n    needs: plan\n" + unlessTested + "    runs-on: " + runner +
			"\n    steps:\n      - uses: ./.github/actions/go\n        with:\n          cache: " + cache + "\n"
	}
	good := map[string]string{
		ciWorkflow: "on: push\njobs:\n  plan:\n    name: plan\n    if: github.event_name == 'push'\n    steps:\n" +
			job("test", "test (${{ matrix.os }})", "${{ matrix.os }}\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]", "tests") +
			job("checks", "linters", "ubuntu-latest", "checks"),
		testedAlready: "for job in tests-Linux-X64 tests-Windows-X64 checks-Linux-X64; do\n",
		testedCommit:  "jobs=\"test (ubuntu-latest)\ntest (windows-latest)\nlinters\"\n",
	}
	requireNoViolations(t, checkPlan(good), "the fixture every canary below breaks once")
	for _, c := range []struct{ rel, old, broken, want string }{
		{ciWorkflow, "    if: github.event_name == 'push'\n", "", "runs on more than a push"},
		{ciWorkflow, "    name: linters\n    needs: plan\n", "    name: linters\n", "checks does not wait for the plan"},
		{ciWorkflow, "    name: linters\n    needs: plan\n" + unlessTested, "    name: linters\n    needs: plan\n    if: needs.plan.outputs.tested == 'false'\n",
			"checks does not run unless the plan said no"},
		{testedCommit, "test (windows-latest)\n", "", "a release does not ask for test (windows-latest)"},
		{testedCommit, "linters", "linters and more", "asks for linters and more, which is no job"},
		{testedAlready, " checks-Linux-X64", "", "does not ask for the cache checks-Linux-X64"},
		{testedAlready, "tests-Windows-X64", "test-Windows-X64", "asks for the cache test-Windows-X64, which no job writes"},
	} {
		files := map[string]string{}
		for rel, body := range good {
			files[rel] = body
		}
		files[c.rel] = strings.Replace(files[c.rel], c.old, c.broken, 1)
		requireViolation(t, checkPlan(files), c.want)
	}
}

var (
	jobName     = regexp.MustCompile(`(?m)^    name: (.+)$`)
	jobRunner   = regexp.MustCompile(`(?m)^    runs-on: (.+)$`)
	matrixOS    = regexp.MustCompile(`(?m)^        os: \[(.+)\]$`)
	askedJobs   = regexp.MustCompile(`(?s)\njobs="([^"]+)"`)
	askedCaches = regexp.MustCompile(`(?m)^for job in (.+); do$`)
)

// runnerCaches is what the cache step calls each runner: ${{ runner.os }} and
// ${{ runner.arch }} of the machine GitHub lends under that name.
var runnerCaches = map[string]string{"ubuntu-latest": "Linux-X64", "windows-latest": "Windows-X64"}

// checkPlan compares the jobs of ci.yml with what the two scripts ask about.
func checkPlan(files map[string]string) []Violation {
	var violations []Violation
	at := func(rel, detail string) { violations = append(violations, Violation{rel, 0, detail}) }
	names, caches := map[string]bool{}, map[string]bool{}
	jobs := jobBlocks(uncommented(files[ciWorkflow]))
	if !strings.Contains(jobs[planJob], "    if: github.event_name == 'push'\n") {
		at(ciWorkflow, "has no plan, or one that runs on more than a push, where there is nothing to compare with")
	}
	for id, job := range jobs {
		if id == planJob {
			continue
		}
		switch {
		case !strings.Contains(job, "    needs: "+planJob+"\n"):
			at(ciWorkflow, "job "+id+" does not wait for the plan, so it runs again over files that were tested")
		case !strings.Contains(job, unlessTested):
			at(ciWorkflow, "job "+id+" does not run unless the plan said no, so a plan that was skipped or failed leaves it out")
		}
		for _, runner := range runnersOf(job) {
			if m := jobName.FindStringSubmatch(job); m != nil {
				names[strings.Replace(m[1], "${{ matrix.os }}", runner, 1)] = true
			}
			if m := cacheName.FindStringSubmatch(job); m != nil {
				caches[m[1]+"-"+runnerCaches[runner]] = true
			}
		}
	}
	compare := func(rel string, want map[string]bool, got []string, missing, unknown string) {
		seen := map[string]bool{}
		for _, name := range got {
			seen[name] = true
			if !want[name] {
				at(rel, strings.Replace(unknown, "%", name, 1))
			}
		}
		for name := range want {
			if !seen[name] {
				at(rel, strings.Replace(missing, "%", name, 1))
			}
		}
	}
	compare(testedCommit, names, asked(askedJobs, "\n"+files[testedCommit], "\n"),
		"a release does not ask for %, so it can be made without it", "asks for %, which is no job of "+ciWorkflow)
	compare(testedAlready, caches, asked(askedCaches, files[testedAlready], " "),
		"does not ask for the cache %, so a main without it is never tested in full and nothing writes it",
		"asks for the cache %, which no job writes, so main is tested in full every time")
	return sortViolations(violations)
}

// runnersOf lists the machines a job runs on, those of its matrix included.
func runnersOf(job string) []string {
	m := jobRunner.FindStringSubmatch(job)
	if m == nil {
		return nil
	}
	if m[1] != "${{ matrix.os }}" {
		return []string{m[1]}
	}
	if m = matrixOS.FindStringSubmatch(job); m == nil {
		return nil
	}
	return strings.Split(m[1], ", ")
}

// asked reads the list a script goes through.
func asked(list *regexp.Regexp, body, separator string) []string {
	m := list.FindStringSubmatch(body)
	if m == nil {
		return nil
	}
	names := strings.Split(m[1], separator)
	sort.Strings(names)
	return names
}

// withPretendGitHub runs a script with gh and git replaced by functions of the
// same name, so nothing is asked over the network. Each answer is a variable,
// and the answer FAIL is a call that failed.
func withPretendGitHub(t *testing.T, bash, script, argument string, answers map[string]string) (int, string) {
	t.Helper()
	pretend := `
say() { [ "$1" != FAIL ] || return 1; printf '%s\n' "$1"; }
gh() {
  case "$2" in
    *"/actions/caches?"*"key=${FAKE_NO_CACHE:-nothing}"*) say 0 ;;
    *"/actions/caches?"*) say "$FAKE_CACHES" ;;
    */pulls) say "$FAKE_HEAD" ;;
    */git/commits/*) say "$FAKE_TREE" ;;
    *"/workflows/ci.yml/runs?"*) say "$FAKE_CI" ;;
    *"/workflows/macos.yml/runs?"*) say "$FAKE_MACOS" ;;
    */actions/runs/7/jobs*) say "$FAKE_JOBS_7" ;;
    */actions/runs/8/jobs*) say "$FAKE_JOBS_8" ;;
    *) echo "asked for $2, which this test does not know" >&2; return 1 ;;
  esac
}
git() {
  case "$1" in
    diff) return "$FAKE_VERSION_CHANGED" ;;
    rev-parse) echo tree-of-main ;;
  esac
}
export -f say gh git
bash "$0" "$1"`
	cmd := exec.Command(bash, "-c", pretend, filepath.ToSlash(filepath.Join(moduleRoot(t), script)), argument)
	cmd.Env = append(os.Environ(), "GITHUB_REPOSITORY=some/repository", "GITHUB_SHA=abc")
	for name, answer := range answers {
		cmd.Env = append(cmd.Env, name+"="+answer)
	}
	return exitCode(t, cmd)
}

// TestMainIsTestedAgainUnlessThePullRequestTestedTheSameFiles asks the script
// behind the plan. One answer leaves the tests out, and every other one, an
// answer GitHub did not give included, runs them all.
func TestMainIsTestedAgainUnlessThePullRequestTestedTheSameFiles(t *testing.T) {
	t.Parallel()
	bash := interpreter(t, "bash")
	same := map[string]string{
		"FAKE_VERSION_CHANGED": "0", "FAKE_CACHES": "1", "FAKE_HEAD": "def", "FAKE_TREE": "tree-of-main", "FAKE_CI": "success",
	}
	for _, c := range []struct{ name, variable, answer, want string }{
		{"the pull request had the same files and passed", "FAKE_CI", "success", "tested=true"},
		{"the version changed", "FAKE_VERSION_CHANGED", "1", "tested=false"},
		{"no cache this week", "FAKE_CACHES", "0", "tested=false"},
		{"one job without its cache", "FAKE_NO_CACHE", "go-checks-", "tested=false"},
		{"caches not answered", "FAKE_CACHES", "FAIL", "tested=false"},
		{"something else than a number", "FAKE_CACHES", "many", "tested=false"},
		{"pushed without a pull request", "FAKE_HEAD", "", "tested=false"},
		{"the pull request not answered", "FAKE_HEAD", "FAIL", "tested=false"},
		{"main had moved on", "FAKE_TREE", "tree-of-the-branch", "tested=false"},
		{"the files not answered", "FAKE_TREE", "FAIL", "tested=false"},
		{"ci failed there", "FAKE_CI", "failure", "tested=false"},
		{"ci still running there", "FAKE_CI", "none", "tested=false"},
		{"ci not answered", "FAKE_CI", "FAIL", "tested=false"},
	} {
		t.Run(c.name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "output")
			answers := map[string]string{"GITHUB_OUTPUT": filepath.ToSlash(output)}
			for name, answer := range same {
				answers[name] = answer
			}
			answers[c.variable] = c.answer
			code, out := withPretendGitHub(t, bash, testedAlready, "0123abcd", answers)
			said, err := os.ReadFile(output) // #nosec G304 -- the file this test named
			if code != 0 || err != nil || strings.TrimSpace(string(said)) != c.want {
				t.Errorf("exit %d, %v, and the plan is %q, want %q\n%s", code, err, said, c.want, out)
			}
		})
	}
}

// TestAReleaseNeedsACommitThatWasTestedInFull asks the script behind the
// release. A green ci is not the answer it takes: on main ci passes without a
// test when the pull request ran them, so each job has to be there and green.
func TestAReleaseNeedsACommitThatWasTestedInFull(t *testing.T) {
	t.Parallel()
	bash := interpreter(t, "bash")
	every := strings.Join(asked(askedJobs, "\n"+readRel(t, moduleRoot(t), testedCommit), "\n"), "\n")
	planOnly := "what is left to test"
	for _, c := range []struct {
		name, ci, macos, jobs7, jobs8 string
		want                          int
		says                          string
	}{
		{"both in full", "7", "9", every, "", 0, "in full: run 7"},
		{"the first run skipped the tests and a later one did not", "7\n8", "9", planOnly, every, 0, "in full: run 8"},
		{"only a run that skipped the tests", "7", "9", planOnly, "", 1, "gh workflow run ci.yml"},
		{"one job missing", "7", "9", strings.Replace(every, "semgrep", "", 1), "", 1, "gh workflow run ci.yml"},
		{"a job whose name only starts the same", "7", "9", strings.Replace(every, "semgrep", "semgrep, later", 1), "", 1, "gh workflow run ci.yml"},
		{"no run of ci", "", "9", "", "", 1, "gh workflow run ci.yml"},
		{"no run on macOS", "7", "", every, "", 1, "gh workflow run macos.yml"},
		{"ci not answered", "FAIL", "9", "", "", 1, "gh workflow run ci.yml"},
		{"the jobs of the first run not answered", "7\n8", "9", "FAIL", every, 0, "in full: run 8"},
		{"the jobs of the only run not answered", "7", "", "FAIL", "", 1, "gh workflow run macos.yml"},
		{"macOS not answered", "7", "FAIL", every, "", 1, "gh workflow run macos.yml"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out := withPretendGitHub(t, bash, testedCommit, "abc", map[string]string{
				"FAKE_CI": c.ci, "FAKE_MACOS": c.macos, "FAKE_JOBS_7": c.jobs7, "FAKE_JOBS_8": c.jobs8,
			})
			if code != c.want || !strings.Contains(out, c.says) {
				t.Errorf("exit %d, want %d and %q\n%s", code, c.want, c.says, out)
			}
		})
	}
}
