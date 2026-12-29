package guard

import (
	"regexp"
	"strings"
	"testing"
)

const (
	goImage     = ".github/golang/Dockerfile"
	lintImage   = ".github/golangci-lint/Dockerfile"
	goToolsMod  = ".github/go-tools/go.mod"
	macProbeMod = "tools/probe-macos-truststore/go.mod"
)

// pinFiles are the files the versions of the tools live in, and the two that
// have to read or watch them.
var pinFiles = []string{"go.mod", goToolsMod, macProbeMod, goImage, ciWorkflow, dependabotConfig}

// TestOneGoVersionEverywhere holds every place that names a version of Go or of
// a tool CI runs to one of them.
//
// WHY A TAG NOTHING RUNS IS HELD TO go.mod. Dependabot moves the tag and leaves
// the go line of a go.mod alone, so its pull request is the notice of a new Go,
// and this is what keeps it from being merged as a notice only. And a version
// written into ci.yml again would be the one that runs, while the updates went
// on arriving for a file nobody reads.
func TestOneGoVersionEverywhere(t *testing.T) {
	requireNoViolations(t, checkPins(pinnedFiles(t)), "the pinned versions")
}

func pinnedFiles(t *testing.T) map[string]string {
	t.Helper()
	root, files := moduleRoot(t), map[string]string{}
	for _, name := range pinFiles {
		files[name] = readRel(t, root, name)
	}
	return files
}

// TestTheVersionGuardCanFail plants each way the versions come apart in the real
// files.
func TestTheVersionGuardCanFail(t *testing.T) {
	for _, c := range []struct {
		name, file, old, broken, want string
	}{
		{"a tag Dependabot moved", goImage, "FROM golang:1", "FROM golang:9", "names Go 9"},
		{"a tag gone", goImage, "FROM golang:", "FROM elsewhere/golang:", "names no version of Go"},
		{"the tools left behind", goToolsMod, "\ngo 1", "\ngo 0", "names Go 0"},
		{"the probe left behind", macProbeMod, "\ngo 1", "\ngo 0", "names Go 0"},
		{"go.mod moved alone", "go.mod", "\ngo 1", "\ngo 9", "while go.mod names 9"},
		{"staticcheck pinned in the workflow", ciWorkflow, "go tool -modfile=" + goToolsMod + " staticcheck",
			"go run honnef.co/go/tools/cmd/staticcheck@2026.2.2", "writes a version of staticcheck"},
		{"govulncheck pinned in the workflow", ciWorkflow, "go tool -modfile=" + goToolsMod + " govulncheck",
			"go run golang.org/x/vuln/cmd/govulncheck@latest", "writes a version of govulncheck"},
		{"golangci-lint pinned in the workflow", ciWorkflow, "golangci-lint@${version%%@*}", "golangci-lint@v2.15.0",
			"writes a version of golangci-lint"},
		{"a file the workflow stopped reading", ciWorkflow, "pinned_image.sh " + lintImage, "pinned_image.sh elsewhere",
			"never reads " + lintImage},
		{"tools nobody watches", dependabotConfig, `directory: "/.github/go-tools"`, `directory: "/elsewhere"`,
			"does not watch /.github/go-tools"},
		{"a bench nobody watches", dependabotConfig, `directory: "/testbed"`, `directory: "/elsewhere"`,
			"does not watch /testbed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := pinnedFiles(t)
			if !strings.Contains(files[c.file], c.old) {
				t.Fatalf("%s does not hold %q, so this case breaks nothing", c.file, c.old)
			}
			files[c.file] = strings.ReplaceAll(files[c.file], c.old, c.broken)
			requireViolation(t, checkPins(files), c.want)
		})
	}
}

var (
	goLine      = regexp.MustCompile(`(?m)^go (\S+)\s*$`)
	goImageLine = regexp.MustCompile(`(?m)^FROM golang:([^@\s]+)@`)
	// writtenVersion is a version of one of the three tools in the workflow
	// itself. One taken from a file is a shell variable, so a dollar passes.
	writtenVersion = regexp.MustCompile(`(staticcheck|govulncheck|golangci-lint)@[^$"\s]`)
)

func checkPins(files map[string]string) []Violation {
	var violations []Violation
	at := func(rel, detail string) { violations = append(violations, Violation{rel, 0, detail}) }

	version := func(rel string, pattern *regexp.Regexp) string {
		if found := pattern.FindStringSubmatch(files[rel]); found != nil {
			return found[1]
		}
		at(rel, "names no version of Go")
		return ""
	}
	project := version("go.mod", goLine)
	for rel, pattern := range map[string]*regexp.Regexp{goToolsMod: goLine, macProbeMod: goLine, goImage: goImageLine} {
		if other := version(rel, pattern); other != "" && other != project {
			at(rel, "names Go "+other+" while go.mod names "+project)
		}
	}

	workflow := uncommented(files[ciWorkflow])
	for _, found := range writtenVersion.FindAllStringSubmatch(workflow, -1) {
		at(ciWorkflow, "writes a version of "+found[1]+" itself, so the file Dependabot moves is one nobody reads")
	}
	for _, read := range []string{"-modfile=" + goToolsMod + " staticcheck", "-modfile=" + goToolsMod + " govulncheck",
		"pinned_image.sh " + lintImage + " golangci/golangci-lint"} {
		if !strings.Contains(workflow, read) {
			at(ciWorkflow, "never reads "+strings.TrimPrefix(strings.TrimPrefix(read, "pinned_image.sh "), "-modfile="))
		}
	}
	watched := uncommented(files[dependabotConfig])
	for _, directory := range []string{"/.github/go-tools", "/testbed"} {
		if !strings.Contains(watched, `directory: "`+directory+`"`) {
			at(dependabotConfig, "does not watch "+directory+", so no new version of what is there is ever proposed")
		}
	}
	return violations
}
