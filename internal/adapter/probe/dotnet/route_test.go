package dotnet

import (
	"reflect"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// THE TWO POWERSHELLS HAVE A ROW ABOUT THE PROXY, dotnet has none, and nobody
// has one off Windows - ADR191. An alias of the Store counts as the program it
// starts.
func TestTheProxyRowsAreAboutTheTwoPowerShells(t *testing.T) {
	source, dirs := sourceOf(dotnetExe, psExe), []string{dotnetDir, appsDir, psDir}
	aliases := aliasesOf(map[string]string{appsPwsh: storePackage})
	want := []proxy.Program{
		{Name: "pwsh", Path: appsPwsh, Habit: proxy.HabitPowerShell},
		{Name: "powershell", Path: psExe, Habit: proxy.HabitWindowsPowerShell},
	}
	if got := Programs(source, noLinks, aliases, dirs, "windows"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := Programs(source, noLinks, noAliases, []string{dotnetDir}, "windows"); got != nil {
		t.Errorf("dotnet alone has %+v", got)
	}
	if got := Programs(source, noLinks, aliases, dirs, "linux"); got != nil {
		t.Errorf("off Windows there is %+v", got)
	}
}
