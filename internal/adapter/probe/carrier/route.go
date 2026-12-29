package carrier

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// WHICH PROXY THE SETTINGS OF THESE PROGRAMS NAME - ADR191. gcloud and Conda
// keep one of their own, and the Azure CLI and the AWS CLI have no such setting.
//
// SOURCE, inviolable rule 18: GetProxyProperties in lib/googlecloudsdk/core/http_proxy.py
// of gcloud 596.0.2, and proxy_servers in base/context.py and
// gateways/connection/session.py of conda 26.11, read 2026-12-24. MEASURED the
// same day by probe S51: a proxy set in either won over the variables and over
// the settings of Windows, for an address NO_PROXY lists as well.

// Programs is the four of them as a typed command starts them, with what their
// own settings say about a proxy for the target.
func Programs(disk file.Disk, pathDirs []string, env Environment, target probe.Target) []proxy.Program {
	lookup := probe.VariablesLookup(env.Variables, env.Platform)
	m := machine{source: disk.Source, resolve: disk.Resolve, files: disk.Files, dirs: disk.Directories,
		platform: env.Platform, lookup: lookup, home: probe.AccountHome(lookup, env.Platform)}
	var programs []proxy.Program
	for _, f := range families {
		names := f.unix
		if m.platform == "windows" {
			names = f.windows
		}
		hits := probe.OnPath(m.source, pathDirs, names...)
		if len(hits) == 0 {
			continue
		}
		p := proxy.Program{Name: f.runtime, Path: hits[0].Path, Habit: proxy.HabitRequests}
		switch f.runtime {
		case report.RuntimeAWSCLI:
			p.Habit = proxy.HabitPython
		case report.RuntimeGcloud:
			p.Own, p.Unread = m.gcloudOwnProxy(m.placeGcloud(p.Path).root, p.Path)
		case report.RuntimeConda:
			p.Own, p.Unread = m.condaOwnProxy(m.placeConda(p.Path).root, p.Path, target)
		}
		programs = append(programs, p)
	}
	return programs
}

// shapeUnread is why the settings beside an installation were not looked for.
func shapeUnread(path string) string {
	return path + " is not in an installation of a shape this program reads, so which settings it reads is not known"
}

// gcloudOwnProxy is the proxy the three properties of gcloud name together.
func (m machine) gcloudOwnProxy(root, path string) (*proxy.OwnProxy, string) {
	if root == "" {
		return nil, shapeUnread(path)
	}
	places, why := m.gcloudProperties(root)
	if why != "" {
		return nil, why
	}
	if named, why := places.namesAProxy(); !named {
		return nil, why
	}
	kind, _ := places.get(gcloudProxy[0])
	address, _ := places.get(gcloudProxy[1])
	port, _ := places.get(gcloudProxy[2])
	scheme, known := gcloudSchemes[strings.ToLower(kind.value)]
	if !known {
		return nil, kind.said() + " is not a kind of proxy this program knows"
	}
	return &proxy.OwnProxy{Value: scheme + "://" + address.value + ":" + port.value, Setting: address.name,
		File: address.file}, ""
}

// gcloudSchemes is how each kind of proxy gcloud knows is reached -
// PROXY_TYPE_MAP in http_proxy_types.py.
var gcloudSchemes = map[string]string{"http": "http", "http_no_tunnel": "http", "socks4": "socks4", "socks5": "socks5"}

// The setting that gives Conda its proxies, and the variable for it.
const (
	condaProxies        = "proxy_servers"
	condaProxiesByShell = "CONDA_PROXY_SERVERS"
)

// condaOwnProxy is the proxy proxy_servers names for the target. The files are
// joined, a later one winning for each key it holds.
func (m machine) condaOwnProxy(root, path string, target probe.Target) (*proxy.OwnProxy, string) {
	if root == "" {
		return nil, shapeUnread(path)
	}
	if value, _ := m.lookup(condaProxiesByShell); value != "" {
		return nil, condaProxiesByShell + " is set, and this program does not read the form it is written in"
	}
	files, why := m.condaFiles(root)
	if why != "" {
		return nil, why
	}
	held := map[string]proxy.OwnProxy{}
	seen := map[string]bool{}
	for _, file := range files {
		if key := probe.PathKey(file); !seen[key] {
			seen[key] = true
			if why := m.condaProxiesIn(file, held); why != "" {
				return nil, why
			}
		}
	}
	for _, key := range proxyKeysOf(target) {
		if own, named := held[key]; named {
			own.Value = m.expanded(own.Value)
			return &own, ""
		}
	}
	return nil, ""
}

// proxyKeysOf are the keys requests looks a proxy for an address up by, in its
// order - select_proxy in src/requests/utils.py of requests 2.34.0.
func proxyKeysOf(target probe.Target) []string {
	asked, err := url.Parse(target.URL)
	if err != nil {
		return nil
	}
	host := asked.Hostname()
	return []string{asked.Scheme + "://" + host, asked.Scheme, "all://" + host, "all"}
}

// condaPair is one line under proxy_servers: a kind of address, or one server
// with its scheme, and the proxy for it.
var condaPair = regexp.MustCompile(`^( +)("[^"\\]+"|'[^']+'|[^\s"'#][^\s"']*?) *:(?: +(.*))?$`)

// condaProxiesIn adds what one settings file says about proxies to held.
func (m machine) condaProxiesIn(path string, held map[string]proxy.OwnProxy) string {
	text, err := probe.ReadText(m.source, path)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		return fmt.Sprintf("conda reads its settings from %s, which could not be read by this program (%v)", path, err)
	}
	top, why := probe.TopOfYAML(path, text)
	switch {
	case why != "":
		return why
	case !top.Keys[condaProxies]:
		return ""
	}
	unread := condaProxies + " in " + path + " is written in a form this program does not read"
	lines := strings.Split(strings.TrimSuffix(top.Bodies[condaProxies], "\n"), "\n")
	depth := ""
	for _, line := range lines {
		pair := condaPair.FindStringSubmatch(line)
		// A MARK LIKE #!final PUTS A FILE ABOVE THE LATER ONES, which is not
		// followed here.
		if pair == nil || strings.Contains(line, "#!") || depth != "" && depth != pair[1] {
			return unread
		}
		depth = pair[1]
		key := strings.Trim(pair[2], `"'`)
		word, ok := probe.WordOfYAML(pair[3])
		if !ok || !word.Quoted && slices.Contains([]string{"", "~", "null", "Null", "NULL", "false", "False"}, word.Value) {
			return unread
		}
		held[key] = proxy.OwnProxy{Value: word.Value, Setting: condaProxies + "." + key, File: path}
	}
	return ""
}
