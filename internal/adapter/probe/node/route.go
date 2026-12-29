package node

import (
	"fmt"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file says which proxy node, npm, yarn and pnpm are told to use by their
// own settings - ADR191. The files are found and taken apart by the readings the
// trust rows use, and only what a proxy key means is written here.
//
// READ 2026-12-24 IN THE RELEASED PACKAGES: npm 11.21.3 - lib/proxy.js of
// @npmcli/agent, lib/index.js of npm-registry-fetch and definitions.js of
// @npmcli/config; yarn 1.22.22 - lib/cli.js; pnpm 10.34.10 - dist/pnpm.cjs;
// pnpm 11.29.1 - createPackageManagerNetworkConfig in dist/pnpm.mjs; and in
// config/src/proxy_keys.rs of pnpm 12.30.1 at
// https://github.com/pnpm/pnpm/tree/v12.30.1/pnpm/crates . MEASURED the same day
// by probe S51: a proxy set with each program's own "config set" won over the
// variables, over the settings of Windows and over a configuration script.

// The keys about proxies, as .npmrc and .yarnrc spell them.
const (
	keyHTTPSProxy = "https-proxy"
	keyHTTPProxy  = "http-proxy"
	keyProxy      = "proxy"
	keyNoProxy    = "noproxy"
	// keyNoProxyDashed is the other spelling pnpm takes, and asks first.
	keyNoProxyDashed = "no-proxy"

	yarnHTTPSProxy = "httpsProxy"
	yarnHTTPProxy  = "httpProxy"
)

var proxyKeyNames = []string{keyHTTPSProxy, keyHTTPProxy, keyProxy, keyNoProxy, keyNoProxyDashed}

// pnpmProxyNames are the same keys in the order of proxyKeyNames, as pnpm's
// config.yaml spells them.
var pnpmProxyNames = []string{"httpsProxy", "httpProxy", "proxy", "noproxy", "noProxy"}

// Programs is node, npm, yarn and pnpm as a typed command starts them, each with
// what its own settings say about proxies for the target of env.
func Programs(ports probe.Ports, pathDirs []string, env Environment) []proxy.Program {
	r := managerRun{ports: ports, env: env, reading: newConfigReading(ports, env)}
	r.reading.proxies = true
	programs := r.nodeProgram(pathDirs)
	for _, manager := range []struct {
		found []launcher
		of    func(launcher) proxy.Program
	}{
		{r.launchers(pathDirs), r.npmProgram},
		{r.starters(report.RuntimeYarn, pathDirs), r.yarnProgram},
		{r.starters(report.RuntimePnpm, pathDirs), r.pnpmProgram},
	} {
		if len(manager.found) > 0 {
			// THE FIRST IS THE ONE A TYPED COMMAND STARTS - the walk keeps PATH's order.
			programs = append(programs, manager.of(manager.found[0]))
		}
	}
	return programs
}

// nodeProgram is node itself, which reads the variables only when it is told to.
func (r managerRun) nodeProgram(pathDirs []string) []proxy.Program {
	hits := probe.OnPath(r.ports.Source, pathDirs, "node.exe", "node")
	if len(hits) == 0 {
		return nil
	}
	p := proxy.Program{Name: report.RuntimeNode, Path: hits[0].Path, Habit: proxy.HabitNode}
	args, err := splitOptions(r.env.Options)
	if err != nil {
		p.Unread = fmt.Sprintf("%v, which Node refuses to start with", err)
		return []proxy.Program{p}
	}
	value, _ := r.reading.lookup("NODE_USE_ENV_PROXY")
	p.Follows = value == "1"
	for _, arg := range args {
		switch strings.ReplaceAll(arg, "_", "-") {
		case "--use-env-proxy":
			p.Follows = true
		case "--no-use-env-proxy":
			p.Unread = "NODE_OPTIONS holds " + arg + ", and which of the two switches wins was not measured"
			if value != "1" {
				p.Follows, p.Unread = false, ""
			}
		}
	}
	return []proxy.Program{p}
}

// ownProxies is what one program's settings say about proxies, or why that was
// not settled.
type ownProxies struct {
	proxy  *proxy.OwnProxy
	except *proxy.OwnExceptions
	why    string
}

// in puts the answer into the program's row.
func (o ownProxies) in(p proxy.Program) proxy.Program {
	p.Own, p.Exceptions, p.Unread = o.proxy, o.except, o.why
	return p
}

func unread(why string) ownProxies { return ownProxies{why: why} }

// proxyKey is one key a program asks for its proxy, and whether false there
// means no proxy at all rather than nothing said.
type proxyKey struct {
	name string
	off  bool
}

// proxiesIn picks the proxy the way all four pick it: the first of the keys that
// names one, each taken from the highest place that has it.
//
// A KEY A HIGHER PLACE LEAVES EMPTY HIDES THE LOWER ONES, and the program goes
// on to its next key and not to the lower place.
func proxiesIn(keys []proxyKey, exceptions []string, highestFirst ...configLayer) ownProxies {
	var said ownProxies
	for _, name := range exceptions {
		v, _ := firstOf(name, highestFirst...)
		value := settledWord(v.value)
		if value == true {
			// EVERY ADDRESS IS LEFT OUT, whatever proxy is named beside it.
			return ownProxies{proxy: ownProxy(v, "")}
		}
		if text, _ := value.(string); text != "" {
			said.except = &proxy.OwnExceptions{List: text, Setting: v.setting(), File: v.from.file}
			break
		}
	}
	for _, key := range keys {
		v, _ := firstOf(key.name, highestFirst...)
		switch value := settledWord(v.value).(type) {
		case nil:
		case bool:
			if value {
				return unread(v.said() + " is true, which names no proxy")
			}
			if key.off {
				said.proxy = ownProxy(v, "")
				return said
			}
		case string:
			said.proxy = ownProxy(v, value)
			return said
		default:
			return unread(v.said() + " is not the address of a proxy")
		}
	}
	return said
}

// settledWord is a value with the words that are not text made what they say. An
// empty one says nothing.
func settledWord(value any) any {
	switch value {
	case "true":
		return true
	case "false":
		return false
	case "", "null", "~":
		return nil
	}
	return value
}

func ownProxy(v configValue, value string) *proxy.OwnProxy {
	return &proxy.OwnProxy{Value: value, Setting: v.setting(), File: v.from.file}
}

// setting is the name a person looks for: the variable, or the key in its file.
func (v configValue) setting() string {
	if v.from.variable != "" {
		return v.from.variable
	}
	return v.inFile()
}

// encrypted says the target is asked for over https.
func (r managerRun) encrypted() bool { return strings.HasPrefix(r.env.Target.URL, "https://") }

func (r managerRun) npmProgram(l launcher) proxy.Program {
	p := proxy.Program{Name: report.RuntimeNpm, Path: l.path, Habit: proxy.HabitNpm, Unread: l.why}
	if p.Unread == "" && l.node == "" {
		p.Unread = noNode
	}
	if p.Unread == "" {
		p.Unread = npmVersionWhy(r.reading, l.dir)
	}
	if p.Unread != "" {
		return p
	}
	layers, why := r.reading.npmLayers(l.dir, l.node)
	if why == "" {
		why = r.reading.npmCleaned(layers)
	}
	if why != "" {
		p.Unread = why
		return p
	}
	return proxiesIn([]proxyKey{{name: keyHTTPSProxy}, {name: keyProxy}}, []string{keyNoProxy},
		highestFirst(layers)...).in(p)
}

// npmCleaned fills the variables into the values about proxies, and drops the
// ones npm drops before it counts the places: anything its url type refuses,
// which leaves the lower place to answer - validateUrl in nopt's type-defs.js.
func (r configReading) npmCleaned(layers []configLayer) string {
	for i := range layers {
		// A LAYER OF ITS OWN, because the one read may be shared with the trust row.
		layer := slices.Clone(layers[i])
		if why := r.fillProxies(layer); why != "" {
			return why
		}
		layers[i] = slices.DeleteFunc(layer, refusedAddress)
	}
	return ""
}

// fillProxies puts the variables into the values about proxies.
func (r configReading) fillProxies(layer configLayer) string {
	for i := range layer {
		raw, isText := layer[i].value.(string)
		if !isText || !slices.Contains(proxyKeyNames, layer[i].key) {
			continue
		}
		text, ok := expand(jsTrim(raw), r.lookup)
		if !ok {
			return layer[i].said() + " " + unsureExpansion
		}
		layer[i].value = text
	}
	return ""
}

// refusedAddress says npm throws the value away because it is no URL to it.
func refusedAddress(v configValue) bool {
	if v.key != keyHTTPSProxy && v.key != keyProxy {
		return false
	}
	switch value := settledWord(v.value).(type) {
	case bool:
		return value || v.key == keyHTTPSProxy
	case string:
		return !strings.Contains(value, ":")
	}
	return v.value == ""
}

func (r managerRun) yarnProgram(l launcher) proxy.Program {
	p := proxy.Program{Name: report.RuntimeYarn, Path: l.path, Habit: proxy.HabitYarnClassic, Unread: l.why}
	reading := r.reading.as(report.RuntimeYarn)
	switch {
	case l.why != "":
	case l.node == "":
		p.Unread = noNode
	case l.pkg.Name == "corepack":
		p.Unread = "Corepack starts the yarn each project names, and yarn 1 and yarn 4 look for a proxy in different places"
	case l.pkg.Name == "yarn" && l.pkg.major == 1:
		return r.classicProxies(reading, l.node).in(p)
	case l.pkg.Name == "@yarnpkg/cli-dist" && l.pkg.major == 4:
		p.Habit = proxy.HabitYarnModern
		return r.modernProxies(reading).in(p)
	default:
		p.Unread = notMeasured(l.pkg, "yarn 1 and yarn 4")
	}
	return p
}

// classicProxies is what yarn 1 takes: https-proxy, and proxy for an http
// address or in place of an https-proxy that names nothing. false in the one it
// asks first means no proxy, and in proxy beside an https address it means
// nothing.
func (r managerRun) classicProxies(reading configReading, node string) ownProxies {
	_, own, npms, why := reading.classicBoth(node, r.env.Root)
	if why != "" {
		return unread(why)
	}
	keys := []proxyKey{{name: keyProxy, off: true}}
	if r.encrypted() {
		keys = []proxyKey{{name: keyHTTPSProxy, off: true}, {name: keyProxy}}
	}
	return proxiesIn(keys, nil, append(own, npms...)...)
}

// modernProxies is what yarn 4 takes: one setting for each scheme, and nothing
// from HTTPS_PROXY - YARN_HTTPS_PROXY is its own.
func (r managerRun) modernProxies(reading configReading) ownProxies {
	variables, file, why := reading.modernPlaces()
	if why == "" {
		why = reading.redirectedModern(variables, file)
	}
	if why != "" {
		return unread(why)
	}
	key := yarnHTTPProxy
	if r.encrypted() {
		key = yarnHTTPSProxy
	}
	if strings.Contains(file.Bodies[yarnNetworks], key) {
		return unread(fmt.Sprintf("%s in %s gives some hosts a proxy of their own, which this program does not match",
			yarnNetworks, reading.modernFile()))
	}
	v, _ := firstOf(key, variables, file.scalars)
	raw, _ := v.value.(string)
	text, unset, why := reading.filled(raw)
	switch {
	case why != "":
		return unread(v.said() + ": " + why)
	case unset:
		return unread(v.said() + " names a variable that is not set, and yarn 4 stops on it")
	}
	return proxiesIn([]proxyKey{{name: key}}, nil, configLayer{{key: v.key, value: text, from: v.from}})
}

func (r managerRun) pnpmProgram(l launcher) proxy.Program {
	p := proxy.Program{Name: report.RuntimePnpm, Path: l.path, Habit: proxy.HabitPnpm, Unread: l.why}
	reading := r.reading.as(report.RuntimePnpm)
	var places []configLayer
	switch {
	case l.why != "":
	case l.node == "" && !l.native():
		p.Unread = noNode
	case l.pkg.Name == "corepack":
		p.Unread = "Corepack starts the pnpm each project names, and the releases of pnpm do not read the same settings"
	case l.pkg.Name == "pnpm" && l.pkg.major >= 8 && l.pkg.major <= 10:
		places, p.Unread = reading.pnpm10Places(l.node)
	case l.pkg.Name == "pnpm" && (l.pkg.major == 11 || l.pkg.major == 12):
		places, p.Unread = reading.pnpmProxyPlaces(l.pkg.major)
	default:
		p.Unread = notMeasured(l.pkg, "pnpm 8 to 12")
	}
	if p.Unread != "" {
		return p
	}
	keys := []proxyKey{{name: keyHTTPSProxy}, {name: keyProxy, off: true}}
	if !r.encrypted() {
		keys = append([]proxyKey{{name: keyHTTPProxy}}, keys...)
	}
	return proxiesIn(keys, []string{keyNoProxyDashed, keyNoProxy}, places...).in(p)
}

// pnpmProxyPlaces is where pnpm 11 and 12 look for a proxy, highest first: their
// own variables, config.yaml, auth.ini and the user's .npmrc.
func (r configReading) pnpmProxyPlaces(major int) ([]configLayer, string) {
	read := r.nativePlaces
	if major == 11 {
		read = r.pnpm11Places
	}
	places, why := read()
	if why != "" {
		return nil, why
	}
	var variables, settings configLayer
	for i, key := range proxyKeyNames {
		if v, named := r.pnpmVariable(strings.ReplaceAll(key, "-", "_")); named {
			variables.set(key, v.value, v.from)
		}
		if v, named := places.settings.scalars.own(pnpmProxyNames[i]); named {
			settings = append(settings, configValue{key: key, spelled: v.key, value: v.value, from: v.from})
		}
	}
	return []configLayer{variables, settings, places.auth, places.user}, ""
}
