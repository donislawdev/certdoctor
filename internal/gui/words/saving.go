package words

// The words of the dialogs that save a file: a copy of the report, and the
// authority's certificate. In a file of their own, beside the evidence's and
// the catalogue's, so the main list stays the size it is
// (tools/size-ceiling.txt).

const (
	// Save report: the dialog that names the file, and what it says while the
	// command line writes it (ADR121 (c)). Where a sentence takes %s it is the
	// name of a format, the name of a file, or a number of seconds.
	SaveTitle        Key = "save.title"
	SaveFolder       Key = "save.folder"
	SaveName         Key = "save.name"
	SaveEnding       Key = "save.ending"
	SaveChoose       Key = "save.choose"
	SaveChooseTitle  Key = "save.choose.title"
	SaveUseFolder    Key = "save.choose.use"
	SaveChoosing     Key = "save.choosing"
	SaveChoosingWhat Key = "save.choosing.what"
	SaveButton       Key = "save.button"
	SaveReplace      Key = "save.replace"
	SaveClose        Key = "save.close"
	SaveNoFolder     Key = "save.nofolder"
	SaveNotWhole     Key = "save.notwhole"
	SaveNoName       Key = "save.noname"
	SaveForbidden    Key = "save.forbidden"
	SaveDevice       Key = "save.device"
	SaveTaken        Key = "save.taken"
	SaveTakenWhat    Key = "save.taken.what"
	SaveWriting      Key = "save.writing"
	SaveFailed       Key = "save.failed"
	SaveStopped      Key = "save.stopped"
	SaveEndedCode    Key = "save.ended.code"
	SaveEnded        Key = "save.ended"
	SaveDone         Key = "save.done"
	SaveDoneWhat     Key = "save.done.what"

	// Save the authority's certificate (ADR166 point 4): what the trust matrix
	// says above its rows when a command waits for the file, what it says once
	// a run saved it, and the dialog that names the file - the Save report
	// dialog, with the words of a certificate.
	AuthorityOffer       Key = "authority.offer"
	AuthorityButton      Key = "authority.button"
	AuthoritySaved       Key = "authority.saved"
	AuthoritySavedWhat   Key = "authority.saved.what"
	AuthorityTitle       Key = "authority.title"
	AuthorityNote        Key = "authority.note"
	AuthorityChooseTitle Key = "authority.choose.title"
	AuthorityTakenWhat   Key = "authority.taken.what"
	AuthorityRunning     Key = "authority.running"
	AuthorityFailed      Key = "authority.failed"
)

var saving = map[Key]string{
	SaveTitle:        "Save the report as %s",
	SaveFolder:       "Folder",
	SaveName:         "Name",
	SaveEnding:       "%s is added when the name does not end with it.",
	SaveChoose:       "Choose",
	SaveChooseTitle:  "The folder to save the report in",
	SaveUseFolder:    "Use this folder",
	SaveChoosing:     "Choosing a folder",
	SaveChoosingWhat: "Choose it in the window your system opened. If you do not see that window, look behind this one.",
	SaveButton:       "Save",
	SaveReplace:      "Replace",
	SaveClose:        "Close",
	SaveNoFolder:     "Choose a folder to save the file in.",
	SaveNotWhole:     "The folder has to be a whole path, the way Choose gives it.",
	SaveNoName:       "Give the file a name.",
	SaveForbidden:    "A name cannot hold < > : \" / \\ | ? * or an invisible character. Windows keeps them for itself, and a saved file is often opened on another machine.",
	SaveDevice:       "%s is a name Windows keeps for a device, so no file can be called that.",
	SaveTaken:        "%s is already in this folder",
	SaveTakenWhat:    "Replace it with this report, or give the file another name.",
	SaveWriting:      "Saving the report",
	SaveFailed:       "The report was not saved",
	SaveStopped:      "certdoctor was still writing it %s s later, so the window stopped it.",
	SaveEndedCode:    "certdoctor ended with exit code %d (%s) without writing it.",
	SaveEnded:        "certdoctor ended without writing it.",
	SaveDone:         "Saved",
	SaveDoneWhat:     "The report is in this file, and Save report opens in its folder next time.",

	AuthorityOffer:       "Some of the commands below need the certificate of the authority at the top of this chain. A store on this machine already trusts that authority, so Cert Doctor can save its certificate to a file and write the file into the commands.",
	AuthorityButton:      "Save the authority's certificate...",
	AuthoritySaved:       "The authority's certificate is saved",
	AuthoritySavedWhat:   "The commands below use this file. It holds the certificate a store on this machine already trusted.",
	AuthorityTitle:       "Save the authority's certificate",
	AuthorityNote:        "Cert Doctor runs the diagnosis again and saves the certificate a store on this machine already trusts - never one the server sent. The report then shows the commands with this file in them.",
	AuthorityChooseTitle: "The folder to save the certificate in",
	AuthorityTakenWhat:   "Replace it with this certificate, or give the file another name. Cert Doctor replaces only a file that holds one certificate and nothing else.",
	AuthorityRunning:     "Running the diagnosis again to find the certificate",
	AuthorityFailed:      "The certificate was not saved",
}
