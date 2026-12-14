package main

import (
	"encoding/pem"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// authoritySave is --save-ca for one run - ADR166: where the certificate goes,
// what it must not replace, and what became of it.
//
// THE LAST FOUR FIELDS ARE FILLED BY THE TRUST LAYER'S PORT during the walk.
// The layer calls it on the goroutine that walks the layers - after its probes
// have returned, never from one of them - so reading them once the walk is over
// needs no lock.
type authoritySave struct {
	path string
	keep []output.Kept
	env  environment

	saved bool
	from  string
	size  int
	err   error
}

// prepareSave answers --save-ca before the first connection, and is nil when
// the switch was not given.
//
// EVERYTHING THAT CAN BE REFUSED WITHOUT THE STORES IS REFUSED HERE - ADR166:
// a path the commands could not quote, and a file this run must not replace.
// The person learns it in a second rather than after a whole diagnosis that
// then saves nothing.
//
// THE PATH BECOMES ABSOLUTE because it goes into commands run elsewhere, and an
// administrator's prompt on Windows starts in System32.
func prepareSave(o *options, env environment) (*authoritySave, *fault) {
	if o.saveCA == "" {
		return nil, nil
	}
	if env.checkCertificate == nil || env.saveCertificate == nil {
		return nil, &fault{exitcode.Runtime, "--save-ca cannot be satisfied: this build has no way to write a file"}
	}
	path, err := filepath.Abs(o.saveCA)
	if err != nil {
		return nil, configFault("--save-ca names %s, which could not be made into a full path: %v", o.saveCA, err)
	}
	if !trust.Quotable(env.platform.OS, path) {
		return nil, configFault("--save-ca names %s, and a command written for this machine cannot carry that path "+
			"safely: it holds a control character, or on Windows one of %s. Name a file whose path holds none of them",
			path, strings.Join(strings.Split(trust.WindowsUnquotable, ""), " "))
	}
	keep := keptBeforeTheRun(o, env)
	if err := env.checkCertificate(path, keep); err != nil {
		return nil, configFault("--save-ca: %v", err)
	}
	return &authoritySave{path: path, keep: keep, env: env}, nil
}

// keptBeforeTheRun lists the files --save-ca must not replace that are known
// before the run: the report --out writes, and every file a variable L0 reads
// names. The list of variables is L0's own rather than a second list of the
// ones that hold a path - a value that names no file never matches one.
func keptBeforeTheRun(o *options, env environment) []output.Kept {
	var keep []output.Kept
	if o.out != "-" {
		keep = append(keep, kept(o.out, "the file --out writes the report to"))
	}
	if env.lookupEnv == nil {
		return keep
	}
	for _, name := range machine.Variables() {
		if value, set := env.lookupEnv(name); set && value != "" {
			keep = append(keep, kept(value, "the file "+name+" names"))
		}
	}
	return keep
}

// kept is one file --save-ca must not replace. A path that is not on this
// machine is compared as written and never looked at, because asking about it
// is a connection to a host nobody named.
func kept(path, by string) output.Kept {
	if file.IsRemote(path) {
		return output.Kept{Path: path, By: by, AsWritten: true}
	}
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	return output.Kept{Path: path, By: by}
}

// port is the trust layer's way of saving the authority, or nil when
// --save-ca was not given.
func (s *authoritySave) port() trust.SaveAuthority {
	if s == nil {
		return nil
	}
	return func(authority report.Anchor, from string, avoid []string) (string, error) {
		keep := slices.Clone(s.keep)
		for _, path := range avoid {
			keep = append(keep, kept(path, "a file a trust store in this report reads"))
		}
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.DER})
		if err := s.env.saveCertificate(s.path, data, keep); err != nil {
			s.err = err
			return "", err
		}
		s.saved, s.from, s.size = true, from, len(data)
		return s.path, nil
	}
}

// tell says on standard error what --save-ca did, and answers the fault a
// failed write ends the run with - IO, as for --out. finished is nil when the
// walk did not finish.
//
// A FILE THAT WAS WRITTEN IS SAID EVEN WHEN THE RUN FAILED AFTER IT: it is the
// one thing this run left on the disk besides a report, and a run interrupted
// after the save must not leave it unmentioned.
func (s *authoritySave) tell(env environment, finished *report.Report) *fault {
	switch {
	case s == nil:
		return nil
	case s.saved:
		fmt.Fprintf(env.stderr, "%s: the certificate of the authority %s trusts was saved to %s, %d bytes\n",
			toolName, s.from, s.path, s.size)
		return nil
	case s.err != nil:
		return &fault{exitcode.IO, trust.UnsavedPrefix + s.err.Error()}
	}
	why := "the run ended without a report to say why"
	if finished != nil {
		for _, note := range finished.Notes {
			if note.Layer == layer.TrustMatrix && strings.HasPrefix(note.Detail, trust.UnsavedPrefix) {
				fmt.Fprintf(env.stderr, "%s: %s\n", toolName, note.Detail)
				return nil
			}
		}
		why = "the trust layer did not say why"
	}
	fmt.Fprintf(env.stderr, "%s: %s%s\n", toolName, trust.UnsavedPrefix, why)
	return nil
}

// tellBeside is tell for a run that ends with a fault of its own: what
// --save-ca did is said first, and a failed write as one more line rather than
// as the code the run ends with.
func (s *authoritySave) tellBeside(env environment) {
	if unsaved := s.tell(env, nil); unsaved != nil {
		complain(env, unsaved)
	}
}
