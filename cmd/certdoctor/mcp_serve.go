package main

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"

	"github.com/donislawdev/certdoctor/internal/adapter/account"
	"github.com/donislawdev/certdoctor/internal/adapter/childprocess"
	"github.com/donislawdev/certdoctor/internal/adapter/consent"
	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/redact"
	"github.com/donislawdev/certdoctor/internal/core/trust"
	"github.com/donislawdev/certdoctor/internal/mcp"
)

// windowsOS is Windows as a report names it.
const windowsOS = "windows"

// assistantWorld is the outside world of "certdoctor mcp", gathered into one
// value a test fills with something inert, as environment is for a run.
type assistantWorld struct {
	// store is the file with what the person allows, and the judge of folders.
	store consent.Store
	// program is the full path an app has to be given to start this one.
	program func() (string, error)
	// run runs this program again as a process of its own.
	run func(ctx context.Context, args []string, input []byte, env []string) child.Process
	// variables are what such a run gets, and whether one of them may be old.
	variables func() (env []string, old bool)
	// save puts a file where nothing is yet.
	save func(path string, data []byte) error
}

// liveAssistants is the real one. It is made when it is asked for and not with
// the environment, because the account's variables are read here for the first
// time and only a server that stays open needs them.
func liveAssistants() (assistantWorld, error) {
	store, err := consent.Open(output.WritePermission, file.IsRemote)
	known := account.Open(account.Read)
	return assistantWorld{
		store:   store,
		program: func() (string, error) { return childprocess.Program(childprocess.Itself) },
		run: func(ctx context.Context, args []string, input []byte, env []string) child.Process {
			return childprocess.Run(ctx, childprocess.Itself, args, input, env)
		},
		variables: func() ([]string, bool) { return known.Whole(os.Environ()) },
		save:      output.WriteNew,
	}, err
}

// assistantsOf is the world of env, or why there is none.
func assistantsOf(env environment) (assistantWorld, *fault) {
	w, err := env.assistants()
	if err != nil {
		return assistantWorld{}, configFault("%v", err)
	}
	return w, nil
}

// serveAssistants serves one assistant app until it closes standard input.
//
// STANDARD OUTPUT BELONGS TO THE PROTOCOL HERE, and nothing else in this process
// writes to it: every run is a process of its own, whose output comes back as
// bytes, and the log goes to standard error, where the apps keep it for a person
// to look into.
//
// Without a place to keep the permission it serves all the same and refuses
// every call with the reason, because an app shows a server that ended as
// broken and says nothing about why.
func serveAssistants(ctx context.Context, in io.Reader, env environment) exitcode.Code {
	w, homeless := env.assistants()
	mcp.Serve(ctx, mcp.Connection{
		In: in, Out: env.stdout, Log: env.stderr,
		Version: toolVersion, System: env.platform.OS, Runtimes: runtimeNames(),
		Allowed: func() (assistants.Permission, error) {
			if homeless != nil {
				return assistants.Permission{}, homeless
			}
			return w.store.Load()
		},
		Run: func(ctx context.Context, args []string, input []byte, set map[string]string) child.Process {
			variables, old := w.variables()
			p := w.run(ctx, args, input, account.Set(variables, set, env.platform.OS == windowsOS))
			p.OldVariables = old
			return p
		},
		Host:  hostOfAddress,
		Proxy: proxy.HostIn,
		// A new one for each text, because a redaction is not for several calls
		// at once.
		Masked: func(text string) string {
			return redact.New(redact.Credentials, redact.Home(env.home)).Accounts(text)
		},
		Folder: mcp.Folder{
			Names: w.store.Names,
			Place: w.store.Place,
			Save: func(folder, name string, data []byte) (string, error) {
				path, _, err := w.store.Place(folder, name)
				if err != nil {
					return "", err
				}
				return path, w.save(path, data)
			},
		},
	})
	return exitcode.OK
}

// hostOfAddress is the host a run given this address would ask about, by the
// very function that run reads it with - so what a person's list of hosts is
// held against is what is looked up, and not another reading of the same text.
func hostOfAddress(address string) (string, error) {
	wire, _, f := readTarget(&options{target: address})
	if f != nil {
		return "", errors.New(redact.New(redact.Credentials).Text(f.message))
	}
	return wire.Hostname(), nil
}

// runtimeNames are the kinds of programs L5 asks, each once.
func runtimeNames() []string {
	var names []string
	for _, d := range trust.All() {
		if !slices.Contains(names, d.Runtime) {
			names = append(names, d.Runtime)
		}
	}
	return names
}
