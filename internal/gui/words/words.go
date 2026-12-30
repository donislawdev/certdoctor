// Package words is the catalogue every word the window writes comes from: a
// key and its text, in English here and in a file of its own for each other
// language (languages.go). What the report says - the verdict, a layer's
// sentence, a finding - comes from the report, is in English in every
// language of the window, and is not here.
package words

// Key names one piece of the window's own text.
type Key string

// RepositoryURL and SupportURL are where GitHub and Donate lead. Addresses
// rather than words - the same in every language - so outside the map. The
// repository's address is also the namespace of the software bill of
// materials (cmd/sbom), which the window cannot import, so a guard reads the
// two out of the source and holds them equal (internal/guard/window_test.go).
const (
	RepositoryURL = "https://github.com/donislawdev/certdoctor"
	SupportURL    = "https://donislawdev.com/support/"
)

const (
	AppName         Key = "app.name"
	StartTitle      Key = "start.title"
	StartLead       Key = "start.lead"
	StartPromise    Key = "start.promise"
	TargetHint      Key = "target.hint"
	TargetExample   Key = "target.example"
	OptionsCard     Key = "options.card"
	OptionsNote     Key = "options.note"
	OptPAC          Key = "opt.pac"
	OptPACHint      Key = "opt.pac.hint"
	OptPACExample   Key = "opt.pac.example"
	OptTimeout      Key = "opt.timeout"
	OptTimeoutHint  Key = "opt.timeout.hint"
	OptLayerTimeout Key = "opt.layertimeout"
	OptLayerHint    Key = "opt.layertimeout.hint"
	OptTimeoutUnit  Key = "opt.timeout.unit"
	OptRedact       Key = "opt.redact"
	OptRedactHint   Key = "opt.redact.hint"
	Diagnose        Key = "action.diagnose"
	RunAgain        Key = "action.again"
	NewTarget       Key = "action.new"
	SaveReport      Key = "action.save"
	Copy            Key = "action.copy"
	Copying         Key = "action.copying"
	Copied          Key = "action.copied"
	CopyTicket      Key = "action.ticket"
	TicketFailed    Key = "ticket.failed"
	Cancel          Key = "action.cancel"

	ExitCode   Key = "verdict.exit"
	Duration   Key = "verdict.duration"
	Privilege  Key = "verdict.privilege"
	Platform   Key = "verdict.platform"
	LayersHead Key = "layers.head"

	ColTrusts   Key = "matrix.trusts"
	ColRuntime  Key = "matrix.runtime"
	ColInstance Key = "matrix.instance"
	ColAnchors  Key = "matrix.anchors"
	ColChosen   Key = "matrix.chosen"
	TrustsYes   Key = "matrix.yes"
	TrustsNo    Key = "matrix.no"
	TrustsNot   Key = "matrix.notassessed"
	// TrustsUnchecked is a program that checks no certificate (ADR169).
	TrustsUnchecked Key = "matrix.unchecked"

	ReportFor     Key = "report.for"
	MatrixCard    Key = "matrix.card"
	TargetCardNew Key = "target.cardnew"

	RunningTitle   Key = "running.title"
	RunningNote    Key = "running.note"
	RunningElapsed Key = "running.elapsed"
	RunningLayers  Key = "running.layers"
	OptionsClosed  Key = "options.closed"
	OptionsSet     Key = "options.set"
	SaveJSON       Key = "save.json"
	SaveJSONNote   Key = "save.json.note"
	SaveHTML       Key = "save.html"
	SaveHTMLNote   Key = "save.html.note"
	SaveMD         Key = "save.md"
	SaveMDNote     Key = "save.md.note"
	EmptyLayer     Key = "layer.empty"
	Back           Key = "action.back"
	MissingTitle   Key = "problem.missing.title"
	MissingWhat    Key = "problem.missing.what"
	MissingTodo    Key = "problem.missing.todo"
	VersionTitle   Key = "problem.version.title"
	VersionWhat    Key = "problem.version.what"
	VersionTodo    Key = "problem.version.todo"
	RefusedTitle   Key = "problem.refused.title"
	RefusedTodo    Key = "problem.refused.todo"
	CrashedTitle   Key = "problem.crashed.title"
	CrashedWhat    Key = "problem.crashed.what"
	CrashedTodo    Key = "problem.crashed.todo"
	Printed        Key = "problem.printed"

	// What became of a run that gave no report to draw (ADR121): the cases
	// the window tells apart, each with what happened and what to do. Where a
	// sentence takes %s it is a path, a version, a number of seconds or the
	// system's own words without their full stop.
	CrashedWhatCode     Key = "problem.crashed.whatcode"
	SchemaWhat          Key = "problem.version.schema"
	NotStartedTitle     Key = "problem.notstarted.title"
	NotStartedWhat      Key = "problem.notstarted.what"
	NotStartedTodo      Key = "problem.notstarted.todo"
	UnreadableTitle     Key = "problem.unreadable.title"
	UnreadableLong      Key = "problem.unreadable.long"
	UnreadableNotReport Key = "problem.unreadable.notreport"
	UnreadableExit      Key = "problem.unreadable.exit"
	UnreadableEmpty     Key = "problem.unreadable.empty"
	UnreadableNoHead    Key = "problem.unreadable.nohead"
	UnreadableTodo      Key = "problem.unreadable.todo"
	OverranTitle        Key = "problem.overran.title"
	OverranWhat         Key = "problem.overran.what"
	OverranTodo         Key = "problem.overran.todo"
	PrintedCut          Key = "problem.printed.cut"
	RunningNoLimit      Key = "running.nolimit"
	LinkGitHub          Key = "link.github"
	LinkDonate          Key = "link.donate"
	LinkFailed          Key = "link.failed"
	LinkFailedNote      Key = "link.failed.note"

	// The card of every command to run, once each, in the two lists of the
	// rights they need - each list with one Copy for all of its lines.
	ToRunCard      Key = "torun.card"
	ToRunYours     Key = "torun.yours"
	ToRunYoursHow  Key = "torun.yours.how"
	ToRunAdmin     Key = "torun.admin"
	ToRunAdminHow  Key = "torun.admin.how"
	ToRunFillIn    Key = "torun.fillin"
	ToRunAfterward Key = "torun.afterward"

	NeedsAdmin Key = "command.admin"

	// When the toolkit gave no window (ADR125 point 1), and the build with no
	// window in it. The same sentence goes to standard error and, on Windows,
	// to a system dialog. Two literals for the refusal rather than one built
	// from pieces, so each reads whole. The cause is the toolkit's own
	// sentence, quoted.
	WindowRefusedTitle  Key = "refusal.title"
	WindowRefused       Key = "refusal.window"
	WindowRefusedCause  Key = "refusal.window.cause"
	NoWindowInThisBuild Key = "refusal.nocgo"

	// The second attempt at a window, with the software renderer shipped
	// beside it on Windows (ADR125 point 2): the note before the second start,
	// what a window asked for the renderer says about loading it, and what the
	// refusal adds about the renderer. Where a sentence takes %s it is a path
	// or the system's own words, without their full stop.
	SoftwareAgain       Key = "software.again"
	SoftwareDrawing     Key = "software.drawing"
	SoftwareNotShipped  Key = "software.notshipped"
	SoftwareNotLoaded   Key = "software.notloaded"
	SoftwareNotBeside   Key = "software.notbeside"
	SoftwareNotReadable Key = "software.notreadable"
	SoftwareStartFailed Key = "software.startfailed"
	SoftwareDidNotHelp  Key = "software.didnothelp"

	// What goes to standard error when the toolkit's own words could not be
	// given to it in the language of the window (OBS206), with the toolkit's
	// reason. The window opens all the same.
	ToolkitOwnLanguage Key = "toolkit.ownlanguage"

	// What goes to standard error when Windows would not narrow where the
	// window looks for a library asked for by name to the system folder
	// (OBS214, ADR152), with the system's reason. The window opens all the same.
	LibrariesUnrestricted Key = "libraries.unrestricted"

	// The places of the window on its bar, and the Tools screen (D23,
	// ADR141). What each tool is called is in tools.go, by its id, and what
	// Settings says is in settings.go.
	NavDiagnose         Key = "nav.diagnose"
	NavTools            Key = "nav.tools"
	NavSettings         Key = "nav.settings"
	ToolsTitle          Key = "tools.title"
	ToolsLead           Key = "tools.lead"
	ToolsHead           Key = "tools.head"
	ToolsSearch         Key = "tools.search"
	ToolsNoMatch        Key = "tools.nomatch"
	ToolClear           Key = "tool.clear"
	ToolChecks          Key = "tool.checks"
	ToolNotes           Key = "tool.notes"
	ToolRunning         Key = "tool.running"
	ToolRefusedTitle    Key = "tool.refused.title"
	ToolRefusedTodo     Key = "tool.refused.todo"
	ToolOverranTitle    Key = "tool.overran.title"
	ToolOverranWhat     Key = "tool.overran.what"
	ToolCrashedTitle    Key = "tool.crashed.title"
	ToolCrashedWhat     Key = "tool.crashed.what"
	ToolUnreadableTitle Key = "tool.unreadable.title"
	ToolUnreadableWhat  Key = "tool.unreadable.what"
	ToolVersionWhat     Key = "tool.version.what"
	ToolTodo            Key = "tool.todo"
	ToolInputTooLong    Key = "tool.input.toolong"
	ToolInputFull       Key = "tool.input.full"
)

var english = map[Key]string{
	NavDiagnose:         "Diagnose",
	NavTools:            "Tools",
	NavSettings:         "Settings",
	ToolsTitle:          "Tools",
	ToolsLead:           "Small tools for what stands around a connection. Each reads only what you give it here, connects to nothing and changes nothing.",
	ToolsHead:           "Tools",
	ToolsSearch:         "Search tools",
	ToolsNoMatch:        "No tool matches what is typed above.",
	ToolClear:           "Clear",
	ToolChecks:          "Checks",
	ToolNotes:           "Before reading it",
	ToolRunning:         "Reading what you gave it...",
	ToolRefusedTitle:    "This cannot be read",
	ToolRefusedTodo:     "Check what was pasted - the whole of it, and nothing else - and try again.",
	ToolOverranTitle:    "The tool did not finish in time",
	ToolOverranWhat:     "It was still running after %s s, so the window stopped it.",
	ToolCrashedTitle:    "The tool stopped without an answer",
	ToolCrashedWhat:     "It ended with exit code %d and wrote nothing to show.",
	ToolUnreadableTitle: "The tool wrote an answer this window cannot read",
	ToolUnreadableWhat:  "What it wrote is not an answer: %s.",
	ToolVersionWhat:     "This window is %s and the certdoctor beside it says %s, so its answer is not drawn.",
	ToolInputTooLong:    "This box takes at most %d KiB, so that was not put in. The command line reads up to %d KiB from a file: certdoctor tool %s --%s <file>",
	ToolInputFull:       "This box takes at most %d KiB, so that was not put in.",
	ToolTodo:            "Run certdoctor tool %s in a terminal with the same input to see what it says, and report it on GitHub.",

	AppName:         "Cert Doctor",
	StartTitle:      "Diagnose a connection",
	StartLead:       "Follows the whole path to an address - name lookup, proxy, TCP and TLS - and asks every trust store on this machine whether it trusts the server.",
	StartPromise:    "Nothing on this machine is changed. Fixes are commands for you to read, copy and run.",
	TargetHint:      "An https:// or http:// address, as you would type it into a browser.",
	TargetExample:   "https://example.com",
	OptionsCard:     "Options",
	OptionsNote:     "The same switches as the command line. A field left empty does what the command line does without its switch.",
	OptPAC:          "PAC script",
	OptPACHint:      "Also read this proxy auto-config script and say where it sends the address.",
	OptPACExample:   "http://proxy.example/proxy.pac",
	OptTimeout:      "Time limit",
	OptTimeoutHint:  "For the whole run. Zero means no limit.",
	OptLayerTimeout: "Layer time limit",
	OptLayerHint:    "For each layer on its own. Zero means no limit.",
	OptTimeoutUnit:  "seconds",
	OptRedact:       "Mask names",
	OptRedactHint:   "Hide host names, and your account name in file paths, before you share the report. Credentials are hidden either way.",
	Diagnose:        "Diagnose",
	RunAgain:        "Run again",
	NewTarget:       "New target",
	SaveReport:      "Save report",
	Copy:            "Copy",
	Copying:         "Copying",
	Copied:          "Copied",
	CopyTicket:      "Copy for a ticket",
	TicketFailed:    "The text was not copied",
	Cancel:          "Cancel",

	ExitCode:   "exit code",
	Duration:   "took",
	Privilege:  "ran",
	Platform:   "on",
	LayersHead: "Layers",

	ColTrusts:       "Trusts this chain",
	ColRuntime:      "Runtime",
	ColInstance:     "Where",
	ColAnchors:      "Anchors",
	ColChosen:       "Found by",
	TrustsYes:       "Yes",
	TrustsNo:        "No",
	TrustsNot:       "Not assessed",
	TrustsUnchecked: "Check is off",

	ReportFor:     "Report for",
	MatrixCard:    "Trust stores on this machine",
	TargetCardNew: "What should Cert Doctor reach?",

	RunningTitle:   "Diagnosing",
	RunningNote:    "Cert Doctor follows the path layer by layer and writes the report when every layer has answered or the time limit is reached.",
	RunningElapsed: "%s s of the %s s limit",
	RunningLayers:  "Context, name lookup, proxy, TCP, TLS and every trust store on this machine",
	OptionsClosed:  "System proxy settings, default time limits, names shown",
	OptionsSet:     "Set: %s",
	SaveJSON:       "JSON",
	SaveJSONNote:   "The whole report as data, for another tool or for certdoctor --from",
	SaveHTML:       "HTML",
	SaveHTMLNote:   "One page to read in a browser or attach to a ticket",
	SaveMD:         "Markdown",
	SaveMDNote:     "Text to paste into a ticket or a chat",
	EmptyLayer:     "This layer has nothing to list on this machine.",
	Back:           "Back",
	MissingTitle:   "certdoctor is missing beside this window",
	MissingWhat:    "The window runs the certdoctor program that came with it, from its own folder, and %s is not there.",
	MissingTodo:    "Unpack the whole download again, so both programs stand in one folder.",
	VersionTitle:   "certdoctor beside this window is another version",
	VersionWhat:    "This window is %s and the certdoctor beside it says %s. A report of another version is not drawn, so nothing on screen can be wrong.",
	VersionTodo:    "Unpack the whole download again, so both programs come from one release.",
	RefusedTitle:   "certdoctor did not accept this",
	RefusedTodo:    "Change the address or the options and try again.",
	CrashedTitle:   "certdoctor stopped without a report",
	CrashedWhat:    "The run ended before it wrote a report, so there is nothing to show.",
	CrashedTodo:    "Run it again. If it stops again, the same command in a terminal shows the same message.",
	Printed:        "What certdoctor printed",

	CrashedWhatCode:     "The run ended with exit code %d (%s) before it wrote a report, so there is nothing to show.",
	SchemaWhat:          "This window draws reports of schema %s, and the certdoctor beside it wrote schema %s. A report of another schema is not drawn, so nothing on screen can be wrong.",
	NotStartedTitle:     "certdoctor beside this window did not start",
	NotStartedWhat:      "The system did not start %s: %s.",
	NotStartedTodo:      "Check that this account may run the file, or unpack the whole download again.",
	UnreadableTitle:     "certdoctor wrote a report this window cannot read",
	UnreadableLong:      "The report is longer than %d MB, the most this window reads.",
	UnreadableNotReport: "What it wrote is not a report: %s.",
	UnreadableExit:      "The report says the run ended with exit code %d, and the program ended with %d.",
	UnreadableEmpty:     "The report has no layers to show.",
	UnreadableNoHead:    "What it wrote does not say which version of certdoctor wrote it, or in which schema.",
	UnreadableTodo:      "Run the same address in a terminal with certdoctor --json to see what it writes, and report it on GitHub.",
	OverranTitle:        "certdoctor did not finish in time",
	OverranWhat:         "It was still running %s s after its %s s limit, so the window stopped it.",
	OverranTodo:         "Run it again. If it stops again, the same address in a terminal shows where certdoctor waits.",
	PrintedCut:          "(the rest is longer than this window shows)",
	RunningNoLimit:      "%s s, with no time limit",
	LinkGitHub:          "GitHub",
	LinkDonate:          "Donate",
	LinkFailed:          "The page did not open",
	LinkFailedNote:      "This desktop did not hand it to a browser. Copy the address and open it yourself.",

	ToRunCard:      "Commands to run",
	ToRunYours:     "As yourself",
	ToRunYoursHow:  "In an ordinary terminal - none of these needs administrator rights.",
	ToRunAdmin:     "As administrator",
	ToRunAdminHow:  "In a terminal with administrator rights - each store's row above says why its command needs them.",
	ToRunFillIn:    "Replace the parts in angle brackets before you run them.",
	ToRunAfterward: "Run the diagnosis again afterwards to see which stores trust the chain.",

	NeedsAdmin: "Needs administrator rights",

	WindowRefusedTitle:  "Cert Doctor could not open its window",
	WindowRefused:       "The window could not be opened: the graphics toolkit was not given one. The window draws through OpenGL 2.1, which a virtual machine without 3D acceleration or a remote desktop session may not offer. The certdoctor command line in the same folder needs no graphics and diagnoses the same way - run \"certdoctor --help\". To get the window, use a graphics driver that provides OpenGL 2.1.",
	WindowRefusedCause:  "The window could not be opened: the graphics toolkit was not given one. The toolkit said: %s. The window draws through OpenGL 2.1, which a virtual machine without 3D acceleration or a remote desktop session may not offer. The certdoctor command line in the same folder needs no graphics and diagnoses the same way - run \"certdoctor --help\". To get the window, use a graphics driver that provides OpenGL 2.1.",
	NoWindowInThisBuild: "certdoctor-gui: this build has no window in it. It was compiled without cgo, which the graphics toolkit needs to reach OpenGL. The certdoctor command line needs neither and diagnoses the same way - run \"certdoctor --help\". To get the window, use a certdoctor-gui built for this system.",

	SoftwareAgain:         "The first attempt to open the window gave no window - usually a graphics driver without OpenGL 2.1. Starting again with the software renderer from the opengl folder beside the program.",
	SoftwareDrawing:       "This window is drawn by the software renderer from the opengl folder beside the program (Mesa llvmpipe), not by the graphics driver. Everything works, and drawing is slower than with a driver that provides OpenGL 2.1.",
	SoftwareNotShipped:    "No software renderer ships for this system, so --software-gl changes nothing here.",
	SoftwareNotLoaded:     "The software renderer from the opengl folder beside the program could not be loaded: %s.",
	SoftwareNotBeside:     "The software renderer was not tried: %s is missing. It ships in the opengl folder of the Windows archive - put that folder back next to certdoctor-gui.exe and start the window again.",
	SoftwareNotReadable:   "The software renderer was not tried: a file of it beside the program could not be read (%s). Check who may read the opengl folder next to certdoctor-gui.exe.",
	SoftwareStartFailed:   "The software renderer was not tried: starting the window again did not work (%s).",
	SoftwareDidNotHelp:    "The software renderer from the opengl folder beside the program was loaded, and the graphics toolkit still could not open a window with it.",
	ToolkitOwnLanguage:    "The menus and dialogs the graphics toolkit draws itself may be in another language than the window: %s",
	LibrariesUnrestricted: "Windows did not let this window load its system libraries from the system folder only, so a file named like one of them next to certdoctor-gui.exe could be loaded in its place: %s",
}

// Kind is the name the window gives a kind of finding. The kinds are the
// report's closed list (docs/18 section 3c); an unknown one is shown as the
// report spells it.
func Kind(kind string) string {
	if s, ok := said(spoken.Kinds, kinds, kind); ok {
		return s
	}
	return kind
}

var kinds = map[string]string{
	"environment_variable": "Environment variable",
	"name_resolution":      "Name lookup",
	"tcp_connect":          "TCP connection",
	"tls_handshake":        "TLS handshake",
	"trust_store":          "Trust store",
	"signing_authority":    "Who signed the certificate",
	"proxy_stack":          "Proxy setting",
	"stack_divergence":     "Proxy settings that disagree",
	"pac_script":           "PAC script",
	"proxy_challenge":      "Proxy sign-in",
	"program_route":        "Program and the proxy",
}

// Reason is the name the window gives a reason for UNKNOWN. The reasons are
// the report's closed list (docs/18 section 5).
func Reason(code string) string {
	if s, ok := said(spoken.Reasons, reasons, code); ok {
		return s
	}
	return code
}

var reasons = map[string]string{ //nolint:gosec // G101: labels for the reasons UNKNOWN gives, no secret
	"unrecognized_output":  "Unrecognised output",
	"timeout":              "Time limit reached",
	"access_denied":        "Access denied",
	"probe_error":          "A probe failed",
	"skipped_budget":       "Skipped for time",
	"transport_error":      "No answer on the wire",
	"nothing_to_check":     "Nothing to check",
	"undetermined":         "Undetermined",
	"limit_exceeded":       "A limit of this program stopped it",
	"credentials_required": "The proxy asks who you are",
}

// Toolkit is the words the graphics toolkit writes itself - the menu of a box
// to type in, the dialog that chooses a folder, the names of the days - in the
// language the window speaks, keyed by the toolkit's own message identifiers,
// the ones in lang/translations/base.en.json of fyne v2.8.5. The window gives
// them to the toolkit under every language it carries words in, so a window
// set to English on a Polish system says Copy rather than Kopiuj, as the rest
// of it does (D21, OBS206). A copy, so no caller can change what the next one
// is given.
func Toolkit() map[string]string {
	words := make(map[string]string, len(toolkit))
	for id := range toolkit {
		words[id], _ = said(spoken.Toolkit, toolkit, id)
	}
	return words
}

var toolkit = map[string]string{
	"Advanced":          "Advanced",
	"Cancel":            "Cancel",
	"Confirm":           "Confirm",
	"Copy":              "Copy",
	"Create Folder":     "Create Folder",
	"Cut":               "Cut",
	"Enter filename":    "Enter filename",
	"Error":             "Error",
	"Favourites":        "Favourites",
	"File":              "File",
	"Folder":            "Folder",
	"New Folder":        "New Folder",
	"No":                "No",
	"OK":                "OK",
	"Open":              "Open",
	"Paste":             "Paste",
	"Quit":              "Quit",
	"Redo":              "Redo",
	"Save":              "Save",
	"Select all":        "Select all",
	"Show Hidden Files": "Show Hidden Files",
	"Undo":              "Undo",
	"Yes":               "Yes",
	"file.name":         "Name",
	"file.parent":       "Parent",
	"friday":            "Friday",
	"friday.short":      "Fri",
	"monday":            "Monday",
	"monday.short":      "Mon",
	"saturday":          "Saturday",
	"saturday.short":    "Sat",
	"sunday":            "Sunday",
	"sunday.short":      "Sun",
	"thursday":          "Thursday",
	"thursday.short":    "Thu",
	"tuesday":           "Tuesday",
	"tuesday.short":     "Tue",
	"wednesday":         "Wednesday",
	"wednesday.short":   "Wed",
}

// written is every map the window's words are in, in English.
var written = []map[Key]string{english, catalogue, evidence, saving, settings, assistantWords, changes, programs}

// T is the text of a key, in the language the window speaks - and in English
// for a key that language has no text of, as the catalogue's have none: that
// screen is for whoever works on the window. A key with no text at all comes
// back as itself in angle brackets, so it cannot pass for a sentence.
func T(k Key) string {
	if s, ok := spoken.Words[k]; ok {
		return s
	}
	for _, words := range written {
		if s, ok := words[k]; ok {
			return s
		}
	}
	return "<" + string(k) + ">"
}
