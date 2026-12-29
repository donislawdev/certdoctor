package assistants

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// ServerName is what this program is called in the settings of every assistant
// app, the same everywhere, so a person finds it in any of them.
const ServerName = "cert-doctor"

// Command is the word after the program that starts the server.
const Command = "mcp"

// SetupWord is the word after it that prints what to paste into an app.
const SetupWord = "config"

// Way is what a person does with the text of a setup.
type Way string

// The ways an assistant app takes a server.
const (
	// RunIt is a line to run in a terminal.
	RunIt Way = "run"
	// EditInApp is text for a settings file the app itself opens.
	EditInApp Way = "app"
	// AddToFile is text to add among the servers of a settings file.
	AddToFile Way = "file"
	// AddToEnd is text to add at the end of a settings file.
	AddToEnd Way = "end"
	// FillIn is a command and its arguments for the fields of a form.
	FillIn Way = "form"
)

// Quote writes one path so that the shells of this system read it as a single
// word, and answers false for one it cannot write safely.
type Quote func(path string) (string, bool)

// App is an assistant app that starts a server on this computer.
type App struct {
	// ID is the name of the app in a command.
	ID string
	// Name is the product name.
	Name string
	// File is the settings file the text goes into, from the home folder and
	// with slashes. Empty where there is none, or where the app opens it itself.
	File string

	shape func(program string) string
}

const (
	claudeCode = "claude-code"
	// Other is the id of the entry for an app this program has no text for.
	Other = "other"
)

// Apps are the assistant apps, in the order they are offered. Only apps that
// start a server on this computer are here: one whose servers are reached by an
// address from its maker's cloud cannot use a program that listens to nothing.
//
// Where each keeps its servers was read in its own documentation on 2026-12-29:
//
//   - Claude Desktop: https://modelcontextprotocol.io/docs/develop/connect-local-servers
//   - Claude Code: https://code.claude.com/docs/en/mcp
//   - VS Code: https://code.visualstudio.com/docs/agents/reference/mcp-configuration,
//     where ~/.copilot/mcp-config.json is the file for every project
//   - Codex: https://developers.openai.com/codex/mcp
//   - Gemini CLI: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md
//   - Grok Build: https://docs.x.ai/build/agents-window/mcp, which names the file
//     of Cursor, ~/.cursor/mcp.json, as the one for every project
//   - Kimi Code: https://moonshotai.github.io/kimi-code/en/customization/mcp.html
//   - Qwen Code: https://github.com/QwenLM/qwen-code/blob/main/docs/users/features/mcp.md
func Apps() []App {
	return []App{
		{ID: "claude-desktop", Name: "Claude Desktop", shape: sharedJSON},
		{ID: claudeCode, Name: "Claude Code"},
		{ID: "vs-code", Name: "VS Code", File: ".copilot/mcp-config.json", shape: copilotJSON},
		{ID: "codex", Name: "Codex", File: ".codex/config.toml", shape: codexTOML},
		{ID: "gemini-cli", Name: "Gemini CLI", File: ".gemini/settings.json", shape: sharedJSON},
		{ID: "grok-build", Name: "Grok Build", File: ".cursor/mcp.json", shape: sharedJSON},
		{ID: "kimi-code", Name: "Kimi Code", File: ".kimi-code/mcp.json", shape: sharedJSON},
		{ID: "qwen-code", Name: "Qwen Code", File: ".qwen/settings.json", shape: sharedJSON},
		{ID: Other, Name: "another app", shape: fields},
	}
}

// AppByID is one app of the list.
func AppByID(id string) (App, bool) {
	all := Apps()
	i := slices.IndexFunc(all, func(a App) bool { return a.ID == id })
	if i < 0 {
		return App{}, false
	}
	return all[i], true
}

// Way is what a person does with this app's text.
func (a App) Way() Way {
	switch {
	case a.ID == claudeCode:
		return RunIt
	case a.ID == Other:
		return FillIn
	case a.File == "":
		return EditInApp
	case strings.HasSuffix(a.File, ".toml"):
		return AddToEnd
	}
	return AddToFile
}

// SetupArgs is the command line that prints this app's text, for the window: it
// has the command line write it, so the two never give a person different texts.
func (a App) SetupArgs() []string { return []string{Command, SetupWord, a.ID} }

// Setup is the text that adds this program to the app, and false when the path
// of the program holds a character that no line for a terminal can carry
// safely. program is the full path of the command line: an app starts its
// servers in a folder of its own choosing and, on macOS, without the PATH of a
// terminal. windows is whether this system is Windows.
func (a App) Setup(program string, windows bool, quote Quote) (string, bool) {
	if a.ID == claudeCode {
		return claudeCodeLine(program, windows, quote)
	}
	return a.shape(program), true
}

// entry is one server in the file shape most apps share.
type entry struct {
	Type    string   `json:"type,omitempty"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Tools   []string `json:"tools,omitempty"`
}

func (s entry) file() string {
	// A server is strings and lists of strings, which always encode.
	text, _ := json.MarshalIndent(map[string]map[string]entry{"mcpServers": {ServerName: s}}, "", "  ")
	return string(text)
}

func sharedJSON(program string) string {
	return entry{Command: program, Args: []string{Command}}.file()
}

// copilotJSON is the shape of Copilot in VS Code. Its tools say which tools of
// the server the assistant may use, and * is all of them.
func copilotJSON(program string) string {
	return entry{Type: "stdio", Command: program, Args: []string{Command}, Tools: []string{"*"}}.file()
}

func codexTOML(program string) string {
	return fmt.Sprintf("[mcp_servers.%s]\ncommand = %s\nargs = [%q]", ServerName, tomlString(program), Command)
}

// tomlString is text as a TOML basic string. A JSON string is one already, the
// two sharing the quotes and every escape the encoder writes, except for DEL,
// which JSON leaves as it is and TOML does not allow - TOML v1.0.0, section
// String, https://toml.io/en/v1.0.0, read 2026-12-29.
func tomlString(text string) string {
	quoted, _ := json.Marshal(text)
	return strings.ReplaceAll(string(quoted), "\x7f", "\\"+"u007F")
}

// claudeCodeLine is the line that adds the server for every project of the
// person.
//
// The two dashes are quoted for PowerShell, which takes a bare pair as its own
// mark on the way into a script: through the claude.ps1 that npm installs they
// never reached claude, which then refused the word after them (measured in
// Bean Network Tester on 2026-12-08, PowerShell 7.7 and 5.1).
func claudeCodeLine(program string, windows bool, quote Quote) (string, bool) {
	path, ok := quote(program)
	if !ok {
		return "", false
	}
	end := "--"
	if windows {
		end = `"--"`
	}
	return "claude mcp add --transport stdio --scope user " + ServerName + " " + end + " " + path + " " + Command, true
}

func fields(program string) string { return "command: " + program + "\narguments: " + Command }

// HowTo is what a person does with the text of Setup, as the command says it.
// The window says the same in its own languages (internal/gui/words).
func (a App) HowTo() string {
	const servers = "If the file already lists servers, add only the " + ServerName + " part to them. "
	switch a.Way() {
	case RunIt:
		return "Run this command in a terminal. It adds Cert Doctor to " + a.Name + " for all your projects."
	case FillIn:
		return "Give the app the command and its argument where it asks for them. The app has to run on this computer."
	case EditInApp:
		return "In " + a.Name + ", open Settings, Developer, Edit Config and add the text to the file it shows. " +
			servers + "Then quit the app and open it again."
	case AddToEnd:
		return "Add the text at the end of the file " + a.File + " in your home folder. Then start a new session of " + a.Name + "."
	case AddToFile:
	}
	return "Add the text to the file " + a.File + " in your home folder. " + servers + "Then start " + a.Name + " again."
}
