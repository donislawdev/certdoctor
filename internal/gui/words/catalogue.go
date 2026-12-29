package words

// The words of the catalogue screen, the hidden screen that shows every part
// in every state. In a file of their own, beside the evidence's, so the main
// list stays the size it is (tools/size-ceiling.txt).

const (
	CatPalette    Key = "cat.palette"
	CatSurfaces   Key = "cat.surfaces"
	CatInks       Key = "cat.inks"
	CatStatuses   Key = "cat.statuses"
	CatAction     Key = "cat.action"
	CatPairs      Key = "cat.pairs"
	CatPairsNote  Key = "cat.pairs.note"
	CatType       Key = "cat.type"
	CatParts      Key = "cat.parts"
	CatMarks      Key = "cat.marks"
	CatBadges     Key = "cat.badges"
	CatButtons    Key = "cat.buttons"
	CatFields     Key = "cat.fields"
	CatCommands   Key = "cat.commands"
	CatMatrix     Key = "cat.matrix"
	CatRail       Key = "cat.rail"
	CatVerdict    Key = "cat.verdict"
	CatChanges    Key = "cat.changes"
	CatPrograms   Key = "cat.programs"
	CatRest       Key = "cat.rest"
	CatHover      Key = "cat.hover"
	CatPress      Key = "cat.press"
	CatFocus      Key = "cat.focus"
	CatDisabled   Key = "cat.disabled"
	CatPrimary    Key = "cat.primary"
	CatSecondary  Key = "cat.secondary"
	CatQuiet      Key = "cat.quiet"
	CatEmpty      Key = "cat.empty"
	CatFilled     Key = "cat.filled"
	CatChecked    Key = "cat.checked"
	CatNeed       Key = "cat.need"
	CatTextPair   Key = "cat.textpair"
	CatShapePair  Key = "cat.shapepair"
	CatSampleLong Key = "cat.sample.long"
	CatOpen       Key = "cat.open"
	CatSelected   Key = "cat.selected"
	CatStates     Key = "cat.states"
	CatQuietHeart Key = "cat.quiet.heart"
	CatHeader     Key = "cat.header"
	CatTrackStart Key = "cat.track.start"
	CatTrackHalf  Key = "cat.track.half"
	CatTrackFull  Key = "cat.track.full"
	CatChanging   Key = "cat.changing"
	CatCopied     Key = "cat.copied"
	CatMaking     Key = "cat.making"
	CatNothing    Key = "cat.nothing"
	CatSelFocus   Key = "cat.selected.focus"
	CatSave       Key = "cat.save"
	CatAsking     Key = "cat.save.asking"
	CatUnusable   Key = "cat.save.unusable"
	CatTaken      Key = "cat.save.taken"
	CatChoosing   Key = "cat.save.choosing"
	CatWriting    Key = "cat.save.writing"
	CatFailed     Key = "cat.save.failed"
	CatSaved      Key = "cat.save.saved"
	// Save the authority's certificate (ADR166 point 4): above the trust
	// matrix, and its dialog in the steps a Save report dialog does not have.
	CatAuthority Key = "cat.authority"
	CatOffered   Key = "cat.authority.offered"
	CatRunning   Key = "cat.authority.running"
	// Commands to run: both lists with parts to fill in, one list ready to
	// paste with lines as long as a real one gets, and a Copy just pressed.
	CatToRun     Key = "cat.torun"
	CatToRunBoth Key = "cat.torun.both"
	CatToRunOne  Key = "cat.torun.one"
	// The title of the window when it shows the catalogue (--catalogue), and
	// what goes to standard error when the report its parts are drawn from
	// could not be read - with the reason.
	CatWindow    Key = "cat.window"
	CatNoExample Key = "cat.noexample"
	// The tools' parts (D23): the tabs on the bar, a tool in the list, and
	// the three kinds of block a tool's answer is drawn with.
	CatToolsPage Key = "cat.toolspage"
	// CatLongLabel names a sample of long words under it - a short label,
	// because the long words as their own label run into the next cell.
	CatLongLabel Key = "cat.long.label"
	CatTabs      Key = "cat.tabs"
	CatToolList  Key = "cat.toollist"
	CatToolParts Key = "cat.toolparts"
	CatToolCode  Key = "cat.toolcode"
	// A tool's input box (ADR144): what it says under itself when it took
	// nothing of a paste over its limit.
	CatToolInput Key = "cat.toolinput"
	CatTooLong   Key = "cat.toolong"
	// What Settings is made of (D32): one of a few to choose from, the line
	// under a field in each thing it says, and the addresses kept.
	CatSettings Key = "cat.settings"
	CatChoice   Key = "cat.settings.choice"
	CatNotes    Key = "cat.settings.notes"
	CatRecent   Key = "cat.settings.recent"
	CatWaiting  Key = "cat.settings.waiting"
	CatDone     Key = "cat.settings.done"
	CatRefused  Key = "cat.settings.refused"
)

var catalogue = map[Key]string{
	CatPalette:    "Palette",
	CatSurfaces:   "Surfaces and edges",
	CatInks:       "Inks",
	CatStatuses:   "Statuses",
	CatAction:     "Main action and keyboard",
	CatPairs:      "Measured contrast",
	CatPairsNote:  "WCAG 2.2: 4.5 for words (1.4.3), 3.0 for edges of controls, focus rings and marks (1.4.11). Measured from the values in look/palette.go, not judged by eye.",
	CatType:       "Ladder of type",
	CatParts:      "Parts",
	CatMarks:      "Status marks - inline, row, verdict",
	CatBadges:     "Badges, answers and chips",
	CatButtons:    "Buttons",
	CatFields:     "Boxes to type in and switches",
	CatCommands:   "Commands",
	CatMatrix:     "Trust matrix rows",
	CatRail:       "Layer list",
	CatVerdict:    "Verdict",
	CatChanges:    "What changed since the run before",
	CatPrograms:   "Programs and which way each goes",
	CatRest:       "rest",
	CatHover:      "pointer over",
	CatPress:      "pressed",
	CatFocus:      "keyboard focus",
	CatDisabled:   "disabled",
	CatPrimary:    "Primary",
	CatSecondary:  "Secondary",
	CatQuiet:      "Quiet",
	CatEmpty:      "empty",
	CatFilled:     "filled",
	CatChecked:    "on",
	CatNeed:       "needs",
	CatTextPair:   "words",
	CatShapePair:  "edge or mark",
	CatSampleLong: "A deliberately long name that keeps going well past the width the column was given",
	CatOpen:       "open",
	CatSelected:   "selected",
	CatStates:     "States of a screen",
	CatQuietHeart: "Quiet, heart",
	CatHeader:     "Bar across the top",
	CatTrackStart: "just started",
	CatTrackHalf:  "under way",
	CatTrackFull:  "at the limit",
	CatChanging:   "set again while the screen stands",
	CatCopied:     "just copied",
	CatMaking:     "while the text is made",
	CatNothing:    "nothing to open",
	CatSelFocus:   "selected, keyboard focus",
	CatSave:       "Save report dialog",
	CatAsking:     "asking, with the name chosen",
	CatUnusable:   "a name that cannot be used",
	CatTaken:      "a file of that name in the folder",
	CatChoosing:   "waiting for the system's folder window, with Cancel",
	CatWriting:    "saving",
	CatFailed:     "not saved, in the command line's words",
	CatSaved:      "saved",
	CatAuthority:  "Save the authority's certificate",
	CatOffered:    "offered above the list of trust stores",
	CatRunning:    "running the diagnosis again, with Cancel",
	CatToRun:      "Commands to run",
	CatToRunBoth:  "both lists, with parts to fill in",
	CatToRunOne:   "one list, ready to paste",
	CatWindow:     "Cert Doctor - every part of the window",
	CatNoExample:  "The catalogue could not be shown: the example report its parts are drawn from did not read (%s).",
	CatToolsPage:  "Tools - every part of a tool's page",
	CatLongLabel:  "long words",
	CatTabs:       "Places of the window",
	CatToolList:   "Tool list",
	CatToolParts:  "A tool's answer - checks and fields",
	CatToolCode:   "A tool's answer - code and text",
	CatToolInput:  "A tool's input",
	CatTooLong:    "a paste over what it takes",
	CatSettings:   "Settings - every part of the screen",
	CatChoice:     "One of a few",
	CatNotes:      "The line under a field",
	CatRecent:     "The addresses kept",
	CatWaiting:    "waiting",
	CatDone:       "done",
	CatRefused:    "not kept",
}
