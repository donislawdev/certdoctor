package guard

import (
	"fmt"
	"regexp"
	"strings"
)

// Which builds each file names: the release script, the job of CI that compiles
// them all, and the job that builds the window. The tests that hold the lists
// to each other are in release_test.go.

// scriptTargets reads the targets=( ... ) list out of the build script.
func scriptTargets(body string) ([][2]string, error) {
	return scriptList(body, "targets")
}

// scriptList reads the list called name out of the build script, one
// goos/goarch on a line.
func scriptList(body, name string) ([][2]string, error) {
	body = "\n" + body
	opening := "\n" + name + "=(\n"
	start := strings.Index(body, opening)
	if start < 0 {
		return nil, fmt.Errorf("no %s=( list", name)
	}
	rest := body[start+len(opening):]
	end := strings.Index(rest, "\n)")
	if end < 0 {
		return nil, fmt.Errorf("the %s=( list is never closed", name)
	}
	var targets [][2]string
	for _, line := range strings.Split(rest[:end], "\n") {
		goos, goarch, ok := strings.Cut(strings.TrimSpace(line), "/")
		if ok {
			targets = append(targets, [2]string{goos, goarch})
		}
	}
	return targets, nil
}

var (
	targetsLine = regexp.MustCompile(`(?m)^\s+TARGETS:\s*(\S.*)$`)
	targetsLoop = "for target in $TARGETS; do"
)

// ciTargets reads the targets the release-build job goes through, one after
// another in one job, from the variable its steps loop over.
func ciTargets(body string) ([][2]string, error) {
	job := uncommented(jobBlocks("\n" + body)["release-build"])
	line := targetsLine.FindStringSubmatch(job)
	if line == nil || !strings.Contains(job, targetsLoop) {
		return nil, fmt.Errorf("no release-build job that names its TARGETS and goes through them")
	}
	var targets [][2]string
	for _, target := range strings.Fields(line[1]) {
		goos, goarch, _ := strings.Cut(target, "/")
		targets = append(targets, [2]string{goos, goarch})
	}
	return targets, nil
}

// jobTargets reads the goos and goarch pairs of one job's matrix.
func jobTargets(body, job string) ([][2]string, error) {
	lines := strings.Split(body, "\n")
	jobStart := regexp.MustCompile(`^  [A-Za-z0-9_-]+:\s*$`)
	pair := regexp.MustCompile(`^\s+(?:- )?(goos|goarch):\s*(\S+)\s*$`)
	var targets [][2]string
	inside, found := false, false
	for _, line := range lines {
		if jobStart.MatchString(line) {
			inside = strings.TrimSpace(line) == job+":"
			found = found || inside
			continue
		}
		if !inside {
			continue
		}
		if m := pair.FindStringSubmatch(line); m != nil {
			if m[1] == "goos" {
				targets = append(targets, [2]string{m[2], ""})
			} else if len(targets) > 0 {
				targets[len(targets)-1][1] = m[2]
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("no %s job", job)
	}
	return targets, nil
}

// checkTargets compares one list of builds with releaseTargets.
func checkTargets(rel string, got [][2]string) []Violation {
	return checkTargetsAgainst(rel, got, releaseTargets, "release target")
}

// checkTargetsAgainst compares one list of builds with the targets a decision
// ships, which what names in a message.
func checkTargetsAgainst(rel string, got, targets [][2]string, what string) []Violation {
	want := map[[2]string]bool{}
	for _, target := range targets {
		want[target] = true
	}
	seen := map[[2]string]bool{}
	var violations []Violation
	for _, target := range got {
		name := target[0] + "/" + target[1]
		switch {
		case seen[target]:
			violations = append(violations, Violation{rel, 0, "builds " + name + " twice"})
		case !want[target]:
			violations = append(violations, Violation{rel, 0, "builds " + name + ", which is not a " + what + " the notices are checked for"})
		}
		seen[target] = true
	}
	for _, target := range targets {
		if !seen[target] {
			violations = append(violations, Violation{rel, 0, "does not build " + target[0] + "/" + target[1] + ", a " + what})
		}
	}
	return sortViolations(violations)
}
