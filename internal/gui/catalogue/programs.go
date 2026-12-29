package catalogue

import (
	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/model"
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
	said := []model.Program{
		{Name: "git", Way: model.WayPast, DecidedBy: model.ByNothing, Proxy: proxy, NamedBy: model.BySystemSettings,
			Command: "git config --global http.proxy http://" + proxy,
			Caveat:  "git uses it for every address - git config --global --unset with the same setting takes it back"},
		{Name: "pip", Way: model.WayPast, DecidedBy: model.ByEnvironment, Setting: "NO_PROXY", Proxy: proxy,
			NamedBy: model.BySystemSettings, Command: "pip config set global.proxy http://" + proxy},
		{Name: "powershell", Way: model.WayPast, DecidedBy: model.ByNothing, Proxy: proxy, NamedBy: model.ByEnvironment,
			Variable: "HTTPS_PROXY", Notes: []string{"no command is offered: Windows PowerShell reads only the proxy " +
				"settings of this account, which are in Settings, Network and internet, Proxy"}},
		{Name: "java", Way: model.WayUnknown, Why: "the installation this java belongs to was not found beside it, so " +
			"the net.properties file it reads is not known"},
		{Name: "pnpm", Way: model.WayProxy, DecidedBy: model.ByOwnSettings, Setting: "httpsProxy", File: file, Proxy: proxy},
		{Name: "pwsh", Way: model.WayProxy, DecidedBy: model.ByScript, Proxy: proxy},
		{Name: "curl", Way: model.WayDirect, DecidedBy: model.ByEnvironment, Setting: "NO_PROXY"},
	}
	for _, name := range []string{"node", "npm", "yarn", "python", "azure-cli", "gcloud", "conda", "aws-cli", "java",
		"powershell"} {
		said = append(said, model.Program{Name: name, Way: model.WayDirect, DecidedBy: model.ByNothing})
	}
	change := func(was, is parts.Side) fyne.CanvasObject {
		return parts.ChangeRow(was, is, parts.Text(parts.Strong, "npm"))
	}
	return parts.Card(words.T(words.CatPrograms), nil, parts.Stack(look.GapCard,
		screens.Programs(model.Groups(said)),
		parts.Stack(look.GapRow,
			parts.ChangeHead(), parts.Rule(),
			change(parts.WaySide(model.WayPast, false), parts.WaySide(model.WayProxy, false)), parts.Rule(),
			change(parts.WaySide(model.WayUnknown, false), parts.WaySide(model.WayDirect, false)), parts.Rule(),
			change(parts.WaySide(model.WayProxy, true), parts.WaySide(model.WayProxy, false)))))
}
