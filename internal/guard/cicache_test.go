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

// What the workflows share: the action every job sets Go up with, the caches it
// keeps, and the images a program is run from. Each of these fails without
// turning anything red. A cache two jobs write under one name goes back to
// holding whatever the quicker one compiled, a release that reads one ships
// what an earlier run left behind, and an image nobody proposes a new version
// of stays where it is.

const (
	goAction    = ".github/actions/go/action.yml"
	pinnedImage = ".github/scripts/pinned_image.sh"
	// offTags is the half of a condition that keeps a step away from a release.
	offTags = "!startsWith(github.ref, 'refs/tags/')"
	// onMain is the only run that writes a cache.
	onMain = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
)

// actionFiles lists the actions of this repository's own, by path.
func actionFiles(t *testing.T, root string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(root, ".github", "actions", "*", "action.yml"))
	if err != nil {
		t.Fatalf("the actions could not be listed: %v", err)
	}
	files := make([]string, 0, len(found))
	for _, path := range found {
		files = append(files, ".github/actions/"+filepath.Base(filepath.Dir(path))+"/action.yml")
	}
	sort.Strings(files)
	return files
}

// TestEachJobKeepsACacheOfItsOwn holds the workflows and the shared action to
// what .github/actions/go/action.yml says about caches.
func TestEachJobKeepsACacheOfItsOwn(t *testing.T) {
	root := moduleRoot(t)
	files := map[string]string{}
	for _, rel := range append(workflowFiles(t, root), actionFiles(t, root)...) {
		files[rel] = readRel(t, root, rel)
	}
	requireNoViolations(t, checkCaches(files), "a cache for each job and none for a release")
}

func TestTheCacheGuardCanFail(t *testing.T) {
	action := "runs:\n  steps:\n" +
		"    - uses: actions/setup-go@abc\n      with:\n        cache: false\n" +
		"    - name: named\n      id: name\n      if: inputs.cache != '' && " + offTags + "\n" +
		"    - name: kept\n      if: steps.name.outputs.key != '' && " + onMain + "\n      uses: actions/cache@abc\n" +
		"    - name: read\n      if: steps.name.outputs.key != '' && !(" + onMain + ")\n      uses: actions/cache/restore@abc\n"
	job := func(name, cache string) string {
		return "  " + name + ":\n    steps:\n      - uses: ./.github/actions/go\n        with:\n          cache: " + cache + "\n"
	}
	workflow := "on:\n  push:\n    branches: [main]\njobs:\n" + job("test", "tests") + job("checks", "checks")
	reader := "on: workflow_dispatch\njobs:\n" + job("window", "tests")
	good := map[string]string{goAction: action, ciWorkflow: workflow, releaseWorkflow: reader}
	if violations := checkCaches(good); len(violations) != 0 {
		t.Fatalf("the fixture every canary below breaks once is itself refused: %v", violations)
	}
	for _, c := range []struct{ rel, old, broken, want string }{
		{goAction, " && " + offTags, "", "a release would be built from what an earlier run left behind"},
		{goAction, "steps.name.outputs.key != '' && " + onMain, onMain, "does not wait for the step that names the cache"},
		{goAction, onMain + "\n", "true\n", "writes a cache on a run that is not a push to main"},
		{goAction, "        cache: false\n", "", "keeps the cache setup-go shares between jobs"},
		{ciWorkflow, "cache: checks", "cache: tests", "is the name of two jobs' caches"},
		{releaseWorkflow, "cache: tests", "cache: window", "reads the cache window, which no job writes"},
		{ciWorkflow, "./.github/actions/go", "actions/setup-go@abc", "keeps the cache setup-go shares between jobs"},
	} {
		files := map[string]string{goAction: good[goAction], ciWorkflow: good[ciWorkflow], releaseWorkflow: good[releaseWorkflow]}
		files[c.rel] = strings.Replace(files[c.rel], c.old, c.broken, 1)
		requireViolation(t, checkCaches(files), c.want)
	}
	requireViolation(t, checkCaches(map[string]string{ciWorkflow: workflow}), "is not there")
}

var (
	cacheName = regexp.MustCompile(`(?m)^\s+cache:\s*([A-Za-z0-9-]+)\s*$`)
	stepItem  = regexp.MustCompile(`(?m)^\s*- (?:name|uses|run|id|if):`)
	// pushesToMain is a workflow that runs on a push to main, whose jobs are the
	// ones that write.
	pushesToMain = regexp.MustCompile(`(?m)^  push:\n    branches: \[main\]$`)
)

// checkCaches reports a job that keeps another job's cache, one that reads a
// cache no job writes, a step that sets Go up with the cache every job shares,
// and a shared action whose caches reach a release or are written by anything
// but main.
func checkCaches(files map[string]string) []Violation {
	var violations []Violation
	at := func(rel, detail string) { violations = append(violations, Violation{rel, 0, detail}) }

	// Only a workflow that runs on a push to main writes a cache. A job of any
	// other reads one, and may read the one of a job that compiles the same.
	owner := map[string]string{}
	readers := map[string]string{}
	for rel, body := range files {
		for _, step := range steps(uncommented(body)) {
			if strings.Contains(step, "uses: actions/setup-go@") && !strings.Contains(step, "cache: false") {
				at(rel, "keeps the cache setup-go shares between jobs, which the first of them to finish writes for all")
			}
		}
		for name, job := range jobBlocks(uncommented(body)) {
			for _, step := range steps(job) {
				m := cacheName.FindStringSubmatch(step)
				if m == nil || !strings.Contains(step, "uses: ./.github/actions/go") {
					continue
				}
				if !pushesToMain.MatchString(uncommented(body)) {
					readers[m[1]] = rel
					continue
				}
				if first := owner[m[1]]; first != "" {
					at(rel, m[1]+" is the name of two jobs' caches, "+first+" and "+name)
				}
				owner[m[1]] = name
			}
		}
	}
	for name, rel := range readers {
		if owner[name] == "" {
			at(rel, "reads the cache "+name+", which no job writes, so the job compiles everything every time")
		}
	}

	action := uncommented(files[goAction])
	if action == "" {
		at(goAction, "is not there, and every job sets Go up with it")
		return sortViolations(violations)
	}
	for _, step := range steps(action) {
		if strings.Contains(step, "id: name\n") && !strings.Contains(step, offTags) {
			at(goAction, "names a cache on a tag, so a release would be built from what an earlier run left behind")
		}
		if !strings.Contains(step, "uses: actions/cache") {
			continue
		}
		if !strings.Contains(step, "if: steps.name.outputs.key != '' && ") {
			at(goAction, "has a cache step that does not wait for the step that names the cache, which is the one that stays away from tags")
		}
		if strings.Contains(step, "uses: actions/cache@") && !strings.Contains(step, "&& "+onMain+"\n") {
			at(goAction, "writes a cache on a run that is not a push to main")
		}
	}
	return sortViolations(violations)
}

// steps cuts a piece of a workflow at the start of each step.
func steps(body string) []string {
	var parts []string
	starts := stepItem.FindAllStringIndex(body, -1)
	for i, start := range starts {
		end := len(body)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		parts = append(parts, body[start[0]:end])
	}
	return parts
}

// TestTheImagesProgramsRunFromArePinnedAndWatched asks the script that reads
// each Dockerfile for the image it names, and Dependabot's configuration
// whether anything proposes the next one.
func TestTheImagesProgramsRunFromArePinnedAndWatched(t *testing.T) {
	root := moduleRoot(t)
	bash := interpreter(t, "bash")
	watched := uncommented(readRel(t, root, dependabotConfig))
	images := map[string]string{"hugo": "ghcr.io/gohugoio/hugo", "semgrep": "semgrep/semgrep",
		"golangci-lint": "golangci/golangci-lint", "golang": "golang"}
	found, err := filepath.Glob(filepath.Join(root, ".github", "*", "Dockerfile"))
	if err != nil {
		t.Fatalf("the Dockerfiles could not be listed: %v", err)
	}
	if len(found) != len(images) {
		t.Errorf("%d Dockerfile(s) under .github and %d of them asked here - one more needs its image named above", len(found), len(images))
	}
	for name, image := range images {
		dockerfile := filepath.Join(root, ".github", name, "Dockerfile")
		if code, out := runPinnedImage(t, bash, dockerfile, image); code != 0 || !strings.HasPrefix(out, image+":") {
			t.Errorf("the image in .github/%s/Dockerfile was refused, exit %d\n%s", name, code, out)
		}
		if !strings.Contains(watched, `- "/.github/`+name+`"`) {
			t.Errorf("%s does not name /.github/%s, so no new version of %s is ever proposed", dependabotConfig, name, image)
		}
	}
	if len(actionFiles(t, root)) > 0 && !strings.Contains(watched, `- "/.github/actions/*"`) {
		t.Errorf("%s does not name /.github/actions/*, so the actions our own action runs are never updated", dependabotConfig)
	}
}

func runPinnedImage(t *testing.T, bash, dockerfile, image string) (int, string) {
	t.Helper()
	return exitCode(t, exec.Command(bash, filepath.ToSlash(filepath.Join(moduleRoot(t), pinnedImage)),
		filepath.ToSlash(dockerfile), image))
}

// TestTheImageScriptRefusesAnImageThatCanMove asks the script about every shape
// in which somebody other than this repository decides what runs.
func TestTheImageScriptRefusesAnImageThatCanMove(t *testing.T) {
	t.Parallel()
	bash := interpreter(t, "bash")
	digest := "@sha256:" + strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		dockerfile string
		want       int
	}{
		"a tag and a digest":             {"# a comment\nFROM some/image:1.2.3" + digest + "\n", 0},
		"a tag with a v and a digest":    {"FROM some/image:v1.2.3" + digest + "\n", 0},
		"a tag alone":                    {"FROM some/image:1.2.3\n", 1},
		"a digest alone":                 {"FROM some/image" + digest + "\n", 1},
		"the newest, whatever it is":     {"FROM some/image:latest" + digest + "\n", 1},
		"another image":                  {"FROM other/image:1.2.3" + digest + "\n", 1},
		"an image whose name goes on":    {"FROM some/image-evil:1.2.3" + digest + "\n", 1},
		"a digest cut short":             {"FROM some/image:1.2.3" + digest[:40] + "\n", 1},
		"something after the digest":     {"FROM some/image:1.2.3" + digest + " AS build\n", 1},
		"two images":                     {"FROM some/image:1.2.3" + digest + "\nFROM some/image:1.2.4" + digest + "\n", 1},
		"a file that names nothing":      {"# FROM some/image:1.2.3" + digest + "\n", 1},
		"a command where the version is": {"FROM some/image:$(id)" + digest + "\n", 1},
	} {
		file := filepath.Join(t.TempDir(), "Dockerfile")
		if err := os.WriteFile(file, []byte(c.dockerfile), 0o600); err != nil {
			t.Fatalf("writing the Dockerfile: %v", err)
		}
		if code, out := runPinnedImage(t, bash, file, "some/image"); code != c.want {
			t.Errorf("%s: the script exited %d, and it has to exit %d\n%s", name, code, c.want, out)
		}
	}
}
