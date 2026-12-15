//go:build !windows

package parts

// lineBreak is what goes between lines put on the clipboard together, here
// the line feed a POSIX shell ends a command at - linebreak_windows.go has
// Windows' own.
const lineBreak = "\n"
