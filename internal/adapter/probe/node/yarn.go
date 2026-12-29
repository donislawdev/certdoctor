package node

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file writes the yarn rows - ADR177, decided by the owner 2026-12-21 - and
// reads what yarn 4 makes of its configuration.
//
// yarn 1 AND yarn 4 READ NO SETTING IN COMMON. Each has its own files, its own
// names for the same three things and its own idea of what a broken one means,
// and yarn 2 and 3 name them a third way. So a row is written for the release
// line package.json names, and for no other.

// yarnRow writes the row of one yarn.
func (r managerRun) yarnRow(l launcher) report.TrustStore {
	store := managerStore(report.RuntimeYarn, l.path)
	reading := r.reading.as("yarn")
	var s trustSettings
	why := l.why
	switch {
	case why != "":
	case l.node == "":
		why = noNode
	case l.pkg.Name == "corepack":
		why = reading.projectsYarn(l.node, r.env.Root)
	case l.pkg.Name == "yarn" && l.pkg.major == 1:
		s, why = reading.yarnClassic(l.node, r.env.Root)
	case l.pkg.Name == "@yarnpkg/cli-dist" && l.pkg.major == 4:
		s, why = reading.yarnModern()
	default:
		why = notMeasured(l.pkg, "yarn 1 and yarn 4")
	}
	return r.judged(store, l.node, s, why)
}

// notMeasured is why a release nobody measured is not judged.
func notMeasured(pkg nodePackage, measured string) string {
	return fmt.Sprintf("it starts %s %s, and this program was measured reading the settings of %s alone", pkg.Name,
		pkg.Version, measured)
}

// projectsYarn is why a yarn Corepack starts cannot be judged by its node, and
// empty when it can.
//
// COREPACK STARTS THE YARN EACH PROJECT NAMES, so its row stands for every
// release at once. With no setting on this machine that any of them reads, they
// all trust what their node does, and that is an answer. With one, the answer
// depends on the project - decided by the owner 2026-12-21.
func (r configReading) projectsYarn(node string, root bool) string {
	const each = "Corepack starts the yarn each project names, and they do not read the same settings - "
	classic, why := r.yarnClassic(node, root)
	if why == "" {
		why = classic.differs("yarn 1")
	}
	if why != "" {
		return each + why
	}
	modern, why := r.yarnModern()
	if why == "" {
		why = modern.differs("yarn 4")
	}
	if _, file, _ := r.modernPlaces(); why == "" {
		if v, named := file.scalars.own(yarnOlderCAFile); named {
			why = v.said() + " names the list of yarn 2 and yarn 3"
		}
	}
	if why != "" {
		return each + why
	}
	return ""
}

// differs says what these settings change for one release line, and is empty when
// they change nothing.
func (s trustSettings) differs(who string) string {
	switch {
	case s.off != nil:
		return s.off.Setting + where(s.off.File) + " turns the check off for " + who
	case s.list != nil:
		return s.list.said() + " is the list of " + who
	}
	return ""
}

// The settings of yarn 4 this program reads, by the names its file gives them.
const (
	yarnCAFile   = "httpsCaFilePath"
	yarnStrict   = "enableStrictSsl"
	yarnPath     = "yarnPath"
	yarnIgnore   = "ignorePath"
	yarnNetworks = "networkSettings"
	// yarnOlderCAFile is what yarn 2 and 3 call httpsCaFilePath - measured with
	// probe S45 on 2.4.2 and 3.8.7. yarn 4 ignores it in its file.
	yarnOlderCAFile = "caFilePath"
)

// yarnModern is what yarn 4 trusts: YARN_ variables over ~/.yarnrc.yml. Read
// 2026-12-21 in yarn 4.19.0 at
// https://github.com/yarnpkg/berry/tree/%40yarnpkg/cli/4.19.0/packages -
// yarnpkg-core/sources/Configuration.ts, httpUtils.ts and miscUtils.ts and
// yarnpkg-cli/sources/lib.ts.
//
// IT READS NO .npmrc AND NO npm_config_ VARIABLE, and it stops on a variable it
// does not know - YARN_CAFILE among them, which yarn 1 reads.
func (r configReading) yarnModern() (trustSettings, string) {
	variables, file, why := r.modernPlaces()
	if why == "" {
		why = r.redirectedModern(variables, file)
	}
	if why != "" {
		return trustSettings{}, why
	}
	if strings.Contains(file.Bodies[yarnNetworks], yarnCAFile) {
		return trustSettings{}, fmt.Sprintf("%s in %s gives some hosts a list of their own, which this program does not match",
			yarnNetworks, r.modernFile())
	}
	on, strict, why := r.modernSwitch(yarnStrict, variables, file.scalars)
	if why != "" {
		return trustSettings{}, why
	}
	if text, isText := strict.value.(string); isText && !on {
		return offBy(strict, text), ""
	}
	v, named := firstOf(yarnCAFile, variables, file.scalars)
	if !named {
		return trustSettings{}, ""
	}
	list, why := r.modernList(v)
	return trustSettings{list: list}, why
}

// redirectedModern is why yarn 4 starts another yarn in place of itself.
func (r configReading) redirectedModern(variables configLayer, file yamlTop) string {
	v, named := firstOf(yarnPath, variables, file.scalars)
	if !named {
		return ""
	}
	if ignored, _, why := r.modernSwitch(yarnIgnore, variables, file.scalars); why == "" && ignored {
		return ""
	}
	return elsewhere(v)
}

func (r configReading) modernFile() string { return filepath.Join(r.home, ".yarnrc.yml") }

// modernPlaces is the two places, and why yarn 4 stops before it reads either.
func (r configReading) modernPlaces() (configLayer, yamlTop, string) {
	if r.home == "" {
		return nil, yamlTop{}, r.homeless()
	}
	var variables configLayer
	for _, v := range r.named("yarn_") {
		key := camel(v.key)
		switch key {
		case keyCAFile, "caFilePath", "strictSsl":
			return nil, yamlTop{}, v.from.variable + " is a setting yarn 4 does not know, and it stops on one"
		}
		variables.set(key, v.value, v.from)
	}
	text, _, why := r.textAt(r.modernFile(), missing)
	if why != "" {
		return nil, yamlTop{}, why
	}
	asked := []string{yarnCAFile, yarnStrict, yarnPath, yarnIgnore, yarnOlderCAFile}
	if r.proxies {
		asked = append(asked, yarnHTTPSProxy, yarnHTTPProxy)
	}
	top, why := topOf(r.modernFile(), text, asked...)
	return variables, top, why
}

// camel is the setting a YARN_ variable names: HTTPS_CA_FILE_PATH is
// httpsCaFilePath.
func camel(rest string) string {
	var b strings.Builder
	for i, word := range strings.Split(strings.ToLower(rest), "_") {
		if i > 0 && word != "" {
			word = strings.ToUpper(word[:1]) + word[1:]
		}
		b.WriteString(word)
	}
	return b.String()
}

// modernSwitch reads a setting that is true or false - parseBoolean of
// miscUtils.ts, which takes 1 and 0 as well and stops on anything else. One that
// is not set is false with a value of nil.
func (r configReading) modernSwitch(key string, highestFirst ...configLayer) (bool, configValue, string) {
	v, _ := firstOf(key, highestFirst...)
	switch v.value {
	case nil, "false", "0":
		return false, v, ""
	case "true", "1":
		return true, v, ""
	}
	return false, v, fmt.Sprintf("%s is neither true nor false, and yarn 4 stops on it", v.said())
}

// modernList is the file httpsCaFilePath names. A path in ~/.yarnrc.yml is
// resolved against the directory that file is in, a ~ is a directory of that
// name, and a file that is not there stops yarn 4.
func (r configReading) modernList(v configValue) (*givenList, string) {
	raw, _ := v.value.(string)
	text, unset, why := r.filled(raw)
	switch {
	case why != "":
		return nil, v.said() + ": " + why
	case unset || text == "":
		return nil, v.said() + " names no file, and yarn 4 stops on it"
	case v.from.file == "" && !probe.NamesOnePlace(text, r.platform):
		return nil, r.fromTheStart(v.from.variable, text)
	}
	path, why := r.under(r.home, v.key, text)
	if why != "" {
		return nil, why
	}
	pem, there, why := r.textAt(path, missing)
	switch {
	case why != "":
		return nil, why
	case !there:
		return nil, path + ", which " + v.said() + " names, is not there, and yarn 4 stops without it"
	}
	return fromFile(path, pem, v), ""
}
