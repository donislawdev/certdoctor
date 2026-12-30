package catalogue

import (
	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
)

// All is the catalogue as the window shows it under --catalogue (GUI rule 4):
// every part in every state, the parts of the tools and of Settings, then the
// palette and the ladder of type, one page under the other in one scroll - and
// the box to type in that should hold the keyboard, so its focused state is
// drawn as well.
func All(icon fyne.Resource, r document.Report) (fyne.CanvasObject, fyne.Focusable) {
	page, focus := Parts(icon, r)
	return parts.VScroll(parts.Stack(0, page, ToolParts(), SettingsParts(), Palette(), TypeLadder(r))), focus
}
