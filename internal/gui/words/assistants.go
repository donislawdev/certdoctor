package words

// The words of the card about AI assistants on the Settings screen (ADR195), in
// a file of their own beside the rest of that screen's.

const (
	AssistantsCard Key = "assistants.card"
	AssistantsNote Key = "assistants.note"

	// What assistants may do.
	AssistantsAllow     Key = "assistants.allow"
	AssistantsRead      Key = "assistants.read"
	AssistantsDiagnose  Key = "assistants.diagnose"
	AssistantsAllowHint Key = "assistants.allow.hint"

	AssistantsHosts        Key = "assistants.hosts"
	AssistantsHostsAny     Key = "assistants.hosts.any"
	AssistantsHostsHint    Key = "assistants.hosts.hint"
	AssistantsHostsRefused Key = "assistants.hosts.refused"

	AssistantsNames     Key = "assistants.names"
	AssistantsNamesMask Key = "assistants.names.mask"
	AssistantsNamesHint Key = "assistants.names.hint"

	AssistantsFolder        Key = "assistants.folder"
	AssistantsFolderTitle   Key = "assistants.folder.title"
	AssistantsFolderHint    Key = "assistants.folder.hint"
	AssistantsFolderRefused Key = "assistants.folder.refused"

	// Adding Cert Doctor to an app: which app, the button that copies what the
	// app takes, and what to do with it. A sentence takes %s for the app, the
	// file and the name of the server, in the order it stands in English.
	AssistantsApp        Key = "assistants.app"
	AssistantsAppAnother Key = "assistants.app.another"
	AssistantsCopy       Key = "assistants.copy"
	AssistantsCopyFailed Key = "assistants.copy.failed"
	AssistantsRunIt      Key = "assistants.how.run"
	AssistantsEditInApp  Key = "assistants.how.app"
	AssistantsAddToFile  Key = "assistants.how.file"
	AssistantsAddToEnd   Key = "assistants.how.end"
	AssistantsFillIn     Key = "assistants.how.form"

	// What is wrong with the file this is kept in, or with writing it, where %s
	// is what the certdoctor command says about the same.
	AssistantsUnusable Key = "assistants.unusable"
	AssistantsNotSaved Key = "assistants.notsaved"
)

var assistantWords = map[Key]string{
	AssistantsCard: "AI assistants",
	AssistantsNote: "Let Claude, Copilot, Codex and other AI apps on this computer diagnose an address with Cert Doctor, read the report and tell you what to run. " +
		"They can do nothing until you tick a box, and they never change the settings of this computer. " +
		"What you allow counts for all of them on this account, from their next question.",

	AssistantsAllow:     "Allow them to",
	AssistantsRead:      "Read reports, decode certificates and tokens",
	AssistantsDiagnose:  "Run diagnoses, which connect to the address",
	AssistantsAllowHint: "An assistant sends what it reads here to the company that runs it.",

	AssistantsHosts:        "Only these hosts",
	AssistantsHostsAny:     "any host",
	AssistantsHostsHint:    "Names with commas between them, such as shop.example.com, *.example.com. Left empty, they may diagnose any address.",
	AssistantsHostsRefused: "Not kept: write the names of hosts with commas between them, without https:// and without a port.",

	AssistantsNames:     "Names",
	AssistantsNamesMask: "Mask host names in the reports they get",
	AssistantsNamesHint: "Your account name in paths is masked too, so a command an assistant shows may need the real path put back.",

	AssistantsFolder:        "Folder for them",
	AssistantsFolderTitle:   "Folder for AI assistants",
	AssistantsFolderHint:    "The one folder where they may save reports and open them again. They add files and never replace one. Left empty, they save nothing.",
	AssistantsFolderRefused: "Not kept: choose a folder made for reports, on this computer. Your home folder and a whole disk cannot be opened to assistants.",

	AssistantsApp:        "Add to an app",
	AssistantsAppAnother: "Another app",
	AssistantsCopy:       "Copy the setup",
	AssistantsCopyFailed: "The setup was not copied",
	AssistantsRunIt:      "This copies a command. Run it in a terminal, and it adds Cert Doctor to %s for all your projects.",
	AssistantsEditInApp: "This copies a text. In %s open Settings, Developer, Edit Config and add it to the file it shows. " +
		"If the file already lists servers, add only the %s part to them. Then quit the app and open it again.",
	AssistantsAddToFile: "This copies a text. Add it to the file %s in your home folder. " +
		"If the file already lists servers, add only the %s part to them. Then start %s again.",
	AssistantsAddToEnd: "This copies a text. Add it at the end of the file %s in your home folder, and then start a new session of %s.",
	AssistantsFillIn:   "This copies a command and its argument. Give them to the app where it asks for a server that runs on this computer.",

	AssistantsUnusable: "The file with this permission cannot be used, so assistants are allowed nothing. Choose here what they may do, and it is written anew.",
	AssistantsNotSaved: "Not changed: %s",
}
