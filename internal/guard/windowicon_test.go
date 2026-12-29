package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The window on Windows shows the icon of its own program file.
//
// The window gives Windows no picture (run_cgo.go), because the one the toolkit
// would hand over is a single large one that Windows scales down badly. What
// stands in the title bar and the task bar is then the resource GLFW loads by
// name when it makes the window's class. A resource under another name builds
// just as well and leaves Windows' blank placeholder there, and nothing in the
// program would say so.
//
// The name is read from the source of GLFW the module cache holds, so a toolkit
// that looks for another one is found here as well.
//
// What this does NOT check: how the icon looks, or that the resource holds
// every size. CI makes the resource again from the .ico and compares the bytes.
func TestTheWindowFindsItsIconInTheProgram(t *testing.T) {
	root, _, err := findModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	glfw := moduleDir(t, root, "github.com/go-gl/glfw/v3.4/glfw")
	source, err := os.ReadFile(filepath.Join(glfw, "glfw", "src", "win32_window.c"))
	if err != nil {
		t.Fatal(err)
	}
	if err := windowIconFault(source, resourceAt(t, root, "cmd/certdoctor-gui/rsrc_windows_amd64.syso")); err != nil {
		t.Errorf("%v\nName the icon in cmd/certdoctor-gui/winres.json as GLFW does, then run: bash .github/scripts/winres.sh", err)
	}

	// The canary: the command line's resource has the same icon under a name of
	// its own, which is what this is here to find. So is a source that no longer
	// loads an icon by name.
	if windowIconFault(source, resourceAt(t, root, "cmd/certdoctor/rsrc_windows_amd64.syso")) == nil {
		t.Error("an icon under another name was accepted, so this check cannot fail")
	}
	if windowIconFault([]byte("wc.hIcon = NULL;"), []byte(asUTF16("GLFW_ICON"))) == nil {
		t.Error("a GLFW that loads no icon by name was accepted, so this check cannot fail")
	}
}

// classIcon is the call GLFW makes for the icon of the window's class.
var classIcon = regexp.MustCompile(`wc\.hIcon = LoadImageW\(GetModuleHandleW\(NULL\),\s*L"([^"]+)", IMAGE_ICON`)

// windowIconFault says why the window would show no icon of ours, or nil.
func windowIconFault(glfwSource, resource []byte) error {
	found := classIcon.FindAllSubmatch(glfwSource, -1)
	if len(found) != 1 {
		return fmt.Errorf("GLFW loads the icon of a window by name in %d places and this expects one - "+
			"read how it picks the icon now", len(found))
	}
	name := string(found[0][1])
	if !strings.Contains(string(resource), asUTF16(name)) {
		return fmt.Errorf("the program carries no resource named %s, so its window shows Windows' placeholder", name)
	}
	return nil
}

// resourceAt is a compiled resource of the repository.
func resourceAt(t *testing.T, root, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		t.Fatalf("no compiled resource: %v\nMake it with: bash .github/scripts/winres.sh", err)
	}
	return raw
}

// moduleDir is where the module cache holds a module this repository builds with.
func moduleDir(t *testing.T, root, module string) string {
	t.Helper()
	cmd := exec.Command("go", "list", "-m", "-json", module)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -m %s: %v", module, err)
	}
	var m struct{ Dir string }
	if err := json.Unmarshal(out, &m); err != nil || m.Dir == "" {
		t.Fatalf("go list -m %s answered no directory (%v) - is the module downloaded?", module, err)
	}
	return m.Dir
}
