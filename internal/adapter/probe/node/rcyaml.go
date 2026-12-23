package node

import "github.com/donislawdev/certdoctor/internal/adapter/probe"

// yamlTop is the top of a .yarnrc.yml or of pnpm's config.yaml, with the words
// asked for as this package's values, so a file and a variable are looked up the
// same way.
type yamlTop struct {
	probe.YAMLTop
	path    string
	scalars configLayer
}

// topOf reads the top of one file - probe.TopOfYAML, where what it takes and
// what it refuses is written down.
func topOf(path, text string, asked ...string) (yamlTop, string) {
	read, why := probe.TopOfYAML(path, text, asked...)
	top := yamlTop{YAMLTop: read, path: path}
	for _, word := range read.Words {
		top.scalars.set(word.Key, word.Value, origin{file: path})
	}
	return top, why
}
