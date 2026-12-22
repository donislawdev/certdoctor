//go:build darwin && cgo

package chooser

// THIS IS THE ONE FILE OF OURS THAT HOLDS C, by the owner's decision of
// 2026-12-22, recorded with ADR178, and systemchooser_test.go in the guards
// refuses it in any other. AppKit offers its open panel in Objective-C alone.
//
// Everything the panel is asked is in the one function below, and what its
// answer means is the Go under it. A Go string is handed over as it is and
// copied by AppKit, so no memory of either side outlives the call.

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework AppKit
#include <AppKit/AppKit.h>
#include <stdlib.h>
#include <string.h>

enum { folderUnanswered = -1, folderCancelled = 0, folderChosen = 1 };

static NSString *textOf(_GoString_ text)
{
	return [[[NSString alloc] initWithBytes:_GoStringPtr(text)
	                                 length:_GoStringLen(text)
	                               encoding:NSUTF8StringEncoding] autorelease];
}

static int chooseFolder(_GoString_ title, _GoString_ folder, char **path)
{
	@autoreleasepool {
		if (![NSThread isMainThread]) {
			return folderUnanswered;
		}
		@try {
			NSOpenPanel *panel = [NSOpenPanel openPanel];
			if (panel == nil) {
				return folderUnanswered;
			}
			panel.canChooseFiles = NO;
			panel.canChooseDirectories = YES;
			panel.canCreateDirectories = YES;
			panel.message = textOf(title);
			NSString *start = textOf(folder);
			if (start.length > 0) {
				panel.directoryURL = [NSURL fileURLWithPath:start isDirectory:YES];
			}
			NSModalResponse response = [panel runModal];
			if (response == NSModalResponseCancel) {
				return folderCancelled;
			}
			const char *chosen = panel.URL.fileSystemRepresentation;
			if (response != NSModalResponseOK || chosen == NULL) {
				return folderUnanswered;
			}
			*path = strdup(chosen);
			return *path == NULL ? folderUnanswered : folderChosen;
		} @catch (NSException *problem) {
			return folderUnanswered;
		}
	}
}

static void forget(char *path)
{
	free(path);
}
*/
import "C"

import "context"

// Ask shows the folder panel of macOS and waits for a person to answer.
//
// AppKit shows a panel from the main thread alone, so it is called on the
// thread that draws, which on macOS is that thread. The panel runs there until
// it closes and the window waits meanwhile, so nothing in it can be pressed and
// asked is not looked at. Called on any other thread it shows nothing and
// answers Unanswered, as it does for a panel that cannot be made or that ends
// some way other than a person choosing or cancelling.
func Ask(_ context.Context, question Question) Answer {
	var path *C.char
	switch C.chooseFolder(question.Title, question.In, &path) {
	case C.folderChosen:
		defer C.forget(path)
		return Answer{Path: C.GoString(path)}
	case C.folderCancelled:
		return Answer{}
	}
	return Answer{Unanswered: true}
}
