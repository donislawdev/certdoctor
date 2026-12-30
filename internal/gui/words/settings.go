package words

// The words of the Settings screen, in a file of their own beside the
// evidence's and the dialogs', so the main list stays the size it is
// (tools/size-ceiling.txt).

const (
	SettingsTitle Key = "settings.title"
	SettingsLead  Key = "settings.lead"

	// The window itself: its language, the size of its text and its own size.
	SettingsWindowCard     Key = "settings.window.card"
	SettingsLanguage       Key = "settings.language"
	SettingsLanguageHint   Key = "settings.language.hint"
	SettingsLanguageSystem Key = "settings.language.system"
	SettingsText           Key = "settings.text"
	SettingsTextHint       Key = "settings.text.hint"
	SettingsTextTheirs     Key = "settings.text.theirs"
	SettingsPercent        Key = "settings.text.percent"
	SettingsSize           Key = "settings.size"
	SettingsKeepSize       Key = "settings.size.keep"

	// What the options on Diagnose start with.
	SettingsRunCard    Key = "settings.run.card"
	SettingsRunNote    Key = "settings.run.note"
	SettingsPassword   Key = "settings.run.password"
	SettingsSeconds    Key = "settings.run.seconds"
	SettingsTooLong    Key = "settings.toolong"
	SettingsNotAddress Key = "settings.run.notaddress"

	SettingsSaveCard   Key = "settings.save.card"
	SettingsFolder     Key = "settings.folder"
	SettingsFolderHint Key = "settings.folder.hint"

	// What the window remembers, where, and how to make it forget.
	SettingsKeptCard      Key = "settings.kept.card"
	SettingsAddresses     Key = "settings.addresses"
	SettingsAddressesKeep Key = "settings.addresses.keep"
	SettingsAddressesHint Key = "settings.addresses.hint"
	SettingsKeptIn        Key = "settings.kept.in"
	SettingsKeptInHint    Key = "settings.kept.in.hint"
	SettingsForget        Key = "settings.forget"
	SettingsForgetHint    Key = "settings.forget.hint"
	SettingsForgotten     Key = "settings.forgotten"

	// What is wrong with the file the settings are kept in. Where a sentence
	// takes %s it is the system's own words or the names of the settings as
	// the file spells them.
	SettingsNotSaved     Key = "settings.notsaved"
	SettingsNotSavedWhat Key = "settings.notsaved.what"
	SettingsDamaged      Key = "settings.damaged"
	SettingsDamagedWhat  Key = "settings.damaged.what"
	SettingsNewerWhat    Key = "settings.newer.what"
	SettingsNotOurs      Key = "settings.damaged.notours"
	SettingsNewer        Key = "settings.damaged.newer"
	SettingsPartly       Key = "settings.partly"
	SettingsPartlyWhat   Key = "settings.partly.what"
	// TargetRecent opens the list of the addresses kept, in the address field.
	TargetRecent Key = "target.recent"
	// SettingsSeeThere is said on the first screen, for a person who would
	// not open Settings to find out.
	SettingsSeeThere Key = "settings.seethere"
)

var settings = map[Key]string{
	SettingsTitle: "Settings",
	SettingsLead:  "They change this window only, all but what you allow AI assistants, which the certdoctor command reads too. A change applies at once, so there is nothing to save.",

	SettingsWindowCard:     "Window",
	SettingsLanguage:       "Language",
	SettingsLanguageHint:   "The window's own words. Reports and what the tools answer stay in English, because they are the text the certdoctor command prints.",
	SettingsLanguageSystem: "Same as the system (%s)",
	SettingsText:           "Text size",
	SettingsTextHint:       "Everything in the window grows with the text, so on a small screen the window may no longer fit.",
	SettingsTextTheirs:     "The FYNE_SCALE environment variable sets the size of this window, so it cannot be chosen here.",
	SettingsPercent:        "%d%%",
	SettingsSize:           "Window size",
	SettingsKeepSize:       "Open the window at the size I left it",

	SettingsRunCard:    "New diagnosis",
	SettingsRunNote:    "What the options on Diagnose start with. You can still change them there for one run.",
	SettingsPassword:   "An address with @ in it may hold a user name or a password, so it is not kept. Type it on Diagnose when you need it.",
	SettingsNotAddress: "Not kept: this does not read as an address.",
	SettingsSeconds:    "Not kept: this has to be a number of seconds, 0 for no limit and at most %d.",
	SettingsTooLong:    "Not kept: this is longer than a setting can be.",

	SettingsSaveCard:   "Saving reports",
	SettingsFolder:     "Folder",
	SettingsFolderHint: "\"Save report\" suggests this folder. Left empty, it suggests the one you last saved to.",

	SettingsKeptCard:      "What this window remembers",
	SettingsAddresses:     "Addresses",
	SettingsAddressesKeep: "Suggest the last %d addresses I diagnosed",
	SettingsAddressesHint: "\"Recent\" in the address field on Diagnose lists them. Only the scheme, the host and the port are kept, never a path or a password. Turning this off erases them.",
	SettingsKeptIn:        "Settings file",
	SettingsKeptInHint:    "This one file holds everything on this screen except what AI assistants may do. The folder you last saved to and the size of the window are in it too.",
	SettingsForget:        "Forget",
	SettingsForgetHint:    "Erases the addresses, the last folder and the size of the window. Everything you set on this screen stays.",
	SettingsForgotten:     "Erased. The window starts remembering again with the next report, and its size from the next start.",

	SettingsNotSaved:     "The settings were not saved",
	SettingsNotSavedWhat: "%s What you changed holds until this window closes.",
	SettingsDamaged:      "The settings file could not be read",
	SettingsDamagedWhat:  "%s The window started with its defaults. That file stays as it is until you change something here.",
	SettingsNewerWhat:    "%s The window started with its defaults. That file is left as it is, so what you change here holds until this window closes.",
	SettingsNotOurs:      "What it holds is not settings this window can read.",
	SettingsNewer:        "A newer Cert Doctor wrote it.",
	SettingsPartly:       "Some settings could not be used",
	SettingsPartlyWhat:   "The settings file holds a value this window does not accept for %s, so the default is used there.",
	TargetRecent:         "Recent",
	SettingsSeeThere:     "Some of the saved settings could not be used. The Settings screen says which, and why.",
}
