//go:build darwin && cgo

package chooser

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// The program that runs the tests starts on the main thread and keeps it from
// here on, so a test, which runs on a goroutine of its own, is never on it.
func init() { runtime.LockOSThread() }

// TestThePanelOfMacOSIsNotShownOffTheMainThread - AppKit shows a panel from the
// main thread alone, and one made anywhere else crashes the program or never
// answers. So asked anywhere else the question is Unanswered at once, which
// sends the window to the toolkit's own folder dialog. Ten seconds without an
// answer is a panel shown, or a thread stuck in AppKit.
func TestThePanelOfMacOSIsNotShownOffTheMainThread(t *testing.T) {
	answered := make(chan Answer, 1)
	go func() {
		answered <- Ask(context.Background(), Question{Title: "The folder to save in", In: "/tmp"})
	}()
	select {
	case got := <-answered:
		if got != (Answer{Unanswered: true}) {
			t.Fatalf("asked off the main thread, the panel answered %+v", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("asked off the main thread, the panel has not answered in ten seconds")
	}
}
