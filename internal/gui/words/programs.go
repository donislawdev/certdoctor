package words

// The words of the programs on this machine and which way each goes to the
// address, in a file of their own for the reason settings.go gives.
//
// NO SENTENCE HERE COUNTS THE PROGRAMS IT IS ABOUT. The same words stand under
// one name and under six, and neither language has one form for both.

const (
	ProgramsCard Key = "programs.card"
	ProgramsLead Key = "programs.lead"

	// The four ways, as the pill beside the names says them.
	ProgramViaProxy Key = "programs.way.proxy"
	ProgramPast     Key = "programs.way.past"
	ProgramDirect   Key = "programs.way.direct"
	ProgramUnknown  Key = "programs.way.unknown"

	ProgramDecidedBy Key = "programs.decidedby"
	ProgramNamedIn   Key = "programs.namedin"
	ProgramWhy       Key = "programs.why"
	// ProgramSettingIn takes a setting and the file it is in.
	ProgramSettingIn Key = "programs.settingin"
	ProgramBySystem  Key = "programs.by.system"
	ProgramByScript  Key = "programs.by.script"
	ProgramByNothing Key = "programs.by.nothing"

	// What stands under a place. ProgramNotRead and ProgramSwitchedOff take the
	// names of the programs: "not read" alone would leave a person asking who by.
	ProgramNotRead     Key = "programs.notread"
	ProgramLeftOut     Key = "programs.leftout"
	ProgramSwitchedOff Key = "programs.switchedoff"
)

var programs = map[Key]string{
	ProgramsCard: "Programs and the proxy",
	ProgramsLead: "Which way the programs on this computer go to this address. It is worked out from their settings - " +
		"none of them was started.",

	ProgramViaProxy: "via proxy",
	ProgramPast:     "past the proxy",
	ProgramDirect:   "direct",
	ProgramUnknown:  "not established",

	ProgramDecidedBy: "Decided by",
	ProgramNamedIn:   "Proxy named in",
	ProgramWhy:       "Why",
	ProgramSettingIn: "%s in %s",
	ProgramBySystem:  "the proxy settings of this account",
	ProgramByScript:  "the automatic configuration script",
	ProgramByNothing: "no proxy is named in any place that is read",

	ProgramNotRead:     "Not read by %s - so the proxy is not used.",
	ProgramLeftOut:     "It leaves this address out of the proxy.",
	ProgramSwitchedOff: "While it is set, the proxy settings of this account are not read by %s.",
}
