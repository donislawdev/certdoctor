package guard

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The macOS icon holds every size in the form macOS draws.
//
// Up to 0.4.0 the two smallest sizes were a PNG under icp4 and icp5. macOS
// reads such a file without a word and draws coloured noise at 16 and 32 pixels
// on a screen that is not Retina, which is what a list in Finder shows there.
// Nothing said so, because the large sizes are right. Measured on macOS 27.2.1
// on 2026-12-29, where Apple's own iconutil writes these two sizes as packed
// channels under ic04 and ic05.
//
// What this does NOT check: that the channels are packed correctly, or how the
// icon looks. assets/icon/appicon.py writes the file and says how macOS was
// asked.
func TestTheMacIconIsDrawnAtEverySize(t *testing.T) {
	root, _, err := findModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "assets", "icon", "certdoctor.icns"))
	if err != nil {
		t.Fatal(err)
	}
	if err := macIconFault(raw); err != nil {
		t.Errorf("%v\nDraw it again: python assets/icon/appicon.py", err)
	}

	// The canary: the shape every release up to 0.4.0 carried, a file one size
	// short, and one cut off in the middle of a chunk.
	chunks, err := macIconChunks(raw)
	if err != nil {
		t.Fatal(err)
	}
	noise := map[string][]byte{"ic04": []byte(pngSignature)}
	short := map[string][]byte{}
	for kind, payload := range chunks {
		short[kind] = payload
		if kind != "ic04" {
			noise[kind] = payload
		}
	}
	delete(short, "ic10")
	for name, broken := range map[string][]byte{
		"a PNG in a small size": macIconOf(noise),
		"a size missing":        macIconOf(short),
		"a file cut short":      raw[:len(raw)-1],
		"no icon at all":        []byte("icns"),
	} {
		if macIconFault(broken) == nil {
			t.Errorf("%s was accepted, so this check cannot fail", name)
		}
	}
}

const pngSignature = "\x89PNG\r\n\x1a\n"

// macIconForms is every size a macOS icon needs and how its content begins.
var macIconForms = map[string]string{
	"ic04": "ARGB", "ic05": "ARGB",
	"ic07": pngSignature, "ic08": pngSignature, "ic09": pngSignature, "ic10": pngSignature,
	"ic11": pngSignature, "ic12": pngSignature, "ic13": pngSignature, "ic14": pngSignature,
}

// macIconFault says what of the icon macOS would not draw, or nil.
func macIconFault(raw []byte) error {
	chunks, err := macIconChunks(raw)
	if err != nil {
		return err
	}
	for kind, form := range macIconForms {
		switch payload, there := chunks[kind]; {
		case !there:
			return fmt.Errorf("the macOS icon has no %s", kind)
		case !bytes.HasPrefix(payload, []byte(form)):
			return fmt.Errorf("%s of the macOS icon does not begin with %q, so macOS draws noise or nothing", kind, form)
		}
	}
	if len(chunks) != len(macIconForms) {
		return fmt.Errorf("the macOS icon holds %d kinds of picture and %d are known here", len(chunks), len(macIconForms))
	}
	return nil
}

// macIconChunks splits an .icns: the word icns and the length of the file, then
// a four letter kind, a length that counts its own eight bytes, and the content.
func macIconChunks(raw []byte) (map[string][]byte, error) {
	if len(raw) < 8 || string(raw[:4]) != "icns" || int(binary.BigEndian.Uint32(raw[4:8])) != len(raw) {
		return nil, fmt.Errorf("the macOS icon is not an .icns of the length it says")
	}
	chunks := map[string][]byte{}
	for rest := raw[8:]; len(rest) > 0; {
		if len(rest) < 8 {
			return nil, fmt.Errorf("the macOS icon ends inside a chunk")
		}
		length := int(binary.BigEndian.Uint32(rest[4:8]))
		if length < 8 || length > len(rest) {
			return nil, fmt.Errorf("a chunk of the macOS icon says it is %d bytes long and %d are left", length, len(rest))
		}
		chunks[string(rest[:4])] = rest[8:length]
		rest = rest[length:]
	}
	return chunks, nil
}

// macIconOf puts chunks together into an .icns again.
func macIconOf(chunks map[string][]byte) []byte {
	var body []byte
	for kind, payload := range chunks {
		body = append(body, kind...)
		body = binary.BigEndian.AppendUint32(body, uint32(len(payload)+8))
		body = append(body, payload...)
	}
	return append(binary.BigEndian.AppendUint32([]byte("icns"), uint32(len(body)+8)), body...)
}
