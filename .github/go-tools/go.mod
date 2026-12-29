// The two Go programs the checks job of ci.yml runs over this tree, in a module
// of their own so that Dependabot proposes the next version of each. Nothing here
// reaches the program people download, and its go.mod knows nothing of these.
//
// Run from the root: go tool -modfile=.github/go-tools/go.mod staticcheck ./...
//
// honnef.co/go/tools is MIT, Copyright (c) 2016 Dominik Honnef. v0.8.2 is the
// release 2026.2.2. golang.org/x/vuln is BSD-3-Clause. Both read at the source of
// the version below on 2026-12-29. A new version means reading them again.
module certdoctor.gotools

go 1.27.5

tool (
	golang.org/x/vuln/cmd/govulncheck
	honnef.co/go/tools/cmd/staticcheck
)

require (
	github.com/BurntSushi/toml v1.4.1-0.20240526193622-a339e1f7089c // indirect
	golang.org/x/exp/typeparams v0.0.0-20231108232855-2478ac86f678 // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/telemetry v0.0.0-20261209163622-71384a4e5764 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.org/x/vuln v1.11.0 // indirect
	honnef.co/go/tools v0.8.2 // indirect
)
