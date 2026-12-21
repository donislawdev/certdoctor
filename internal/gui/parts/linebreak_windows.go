package parts

// lineBreak is what goes between lines put on the clipboard together, here
// the carriage return and line feed text on Windows is written with.
//
// A JUDGEMENT, NOT A MEASUREMENT: the toolkit and the library under it hand
// the text to the clipboard as it is (fyne v2.8.5, internal/driver/glfw,
// clipboard.go, setContent), so the line break is this program's choice, and
// the pair is how text on Windows ends a line - the break a program there that
// takes a paste is surest to read as one.
const lineBreak = "\r\n"
