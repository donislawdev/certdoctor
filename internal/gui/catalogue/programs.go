package catalogue

import (
	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// programs is the card of the programs and which way each goes: every way, each
// kind of place that can decide it, a command, a reason and a note, with more
// names and a longer path than one line holds. Under it, the two sides of a
// change for every way.
func programs() fyne.CanvasObject {
	const (
		proxy = "proxy.example:8080"
		file  = `C:\Users\jdoe\AppData\Roaming\A folder with a long name\that keeps going\pnpm\config\config.yaml`
	)
	said := []document.Program{
		{Name: "git", Way: document.WayPast, DecidedBy: document.ByNothing, Proxy: proxy, NamedBy: document.BySystemSettings,
			Command: "git config --global http.proxy http://" + proxy,
			Caveat:  "git uses it for every address - git config --global --unset with the same setting takes it back"},
		{Name: "pip", Way: document.WayPast, DecidedBy: document.ByEnvironment, Setting: "NO_PROXY", Proxy: proxy,
			NamedBy: document.BySystemSettings, Command: "pip config set global.proxy http://" + proxy},
		{Name: "powershell", Way: document.WayPast, DecidedBy: document.ByNothing, Proxy: proxy, NamedBy: document.ByEnvironment,
			Variable: "HTTPS_PROXY", Notes: []string{"no command is offered: Windows PowerShell reads only the proxy " +
				"settings of this account, which are in Settings, Network and internet, Proxy"}},
		{Name: "java", Way: document.WayUnknown, Why: "the installation this java belongs to was not found beside it, so " +
			"the net.properties file it reads is not known"},
		{Name: "pnpm", Way: document.WayProxy, DecidedBy: document.ByOwnSettings, Setting: "httpsProxy", File: file, Proxy: proxy},
		{Name: "pwsh", Way: document.WayProxy, DecidedBy: document.ByScript, Proxy: proxy},
		{Name: "curl", Way: document.WayDirect, DecidedBy: document.ByEnvironment, Setting: "NO_PROXY"},
	}
	for _, name := range []string{"node", "npm", "yarn", "python", "azure-cli", "gcloud", "conda", "aws-cli", "java",
		"powershell"} {
		said = append(said, document.Program{Name: name, Way: document.WayDirect, DecidedBy: document.ByNothing})
	}
	change := func(was, is parts.Side) fyne.CanvasObject {
		return parts.ChangeRow(was, is, parts.Text(parts.Strong, "npm"))
	}
	return parts.Card(words.T(words.CatPrograms), nil, parts.Stack(look.GapCard,
		screens.Programs(document.Groups(said)),
		parts.Stack(look.GapRow,
			parts.ChangeHead(), parts.Rule(),
			change(parts.WaySide(document.WayPast, false), parts.WaySide(document.WayProxy, false)), parts.Rule(),
			change(parts.WaySide(document.WayUnknown, false), parts.WaySide(document.WayDirect, false)), parts.Rule(),
			change(parts.WaySide(document.WayProxy, true), parts.WaySide(document.WayProxy, false)))))
}
