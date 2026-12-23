package certfacts

import (
	"bytes"
	"encoding/pem"
)

// endOfBlock starts the line that ends a PEM block, with the line break before
// it, the way encoding/pem looks for it.
var endOfBlock = []byte("\n-----END ")

// NextPEM is the next PEM block of data and what stands after it, or nil and
// data itself when no block is left. Everything here that reads a bundle walks
// it with this one, and not with pem.Decode.
//
// BECAUSE pem.Decode GIVES UP ON THE WHOLE FILE AT ONE DAMAGED ENTRY. It skips
// most of them, and one it does not: an entry whose END line holds a colon and
// has nothing but header lines above it, such as an empty block with a note
// after its END. Go takes that line for a header, loses its place, and answers
// that there is no block left (encoding/pem of Go 1.27.5, the endTrailerIndex
// below zero). Measured 2026-12-23: 0 of the 2 good certificates below such an
// entry were read. A trust store read that way holds none of its authorities
// from there on, so this program would call a store that trusts the server one
// that does not, and tell its owner to add a certificate the store already has.
//
// EACH END LINE IS HANDED TO pem.Decode ON ITS OWN, with what stands between it
// and the one before. What Go reads is read the same, because Go looks for a
// block the same way - the first END, then the last BEGIN above it - and what it
// loses its place in ends at the end of that one line. Every byte is looked at
// a fixed number of times, however many damaged entries there are.
func NextPEM(data []byte) (*pem.Block, []byte) {
	for rest := data; ; {
		at := bytes.Index(rest, endOfBlock)
		if at < 0 {
			return nil, data
		}
		after := at + len(endOfBlock)
		line := len(rest)
		if end := bytes.IndexByte(rest[after:], '\n'); end >= 0 {
			line = after + end + 1
		}
		if block, _ := pem.Decode(rest[:line]); block != nil {
			return block, rest[line:]
		}
		rest = rest[after:]
	}
}
