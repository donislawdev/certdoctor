package trust

import "github.com/donislawdev/certdoctor/internal/core/report"

// npmDescriptor is the entry of the registry in descriptor.go for npm - ADR173.
var npmDescriptor = Descriptor{
	ID:      report.RuntimeNpm,
	Runtime: report.RuntimeNpm,
	AskedBy: report.RuntimeNode,
	TrustSource: "what each npm on PATH trusts, as its configuration decides - the lists of the node it runs on, " +
		"unless ca or cafile gives it a list of its own, which then replaces them whole, and no list at all when " +
		"strict-ssl is false; read from the npmrc inside npm, the global and the user's configuration files and " +
		"the npm_config_ variables, and only a self-signed certificate ends a chain",
	Source: Measured,
	Evidence: "Measured 2026-12-15 with probe S43, thirty-six cases and a thirty-seventh over the network, with a " +
		"request over loopback as the signal: npm 8.19.4 on node 16, 10.8.2 on node 20, and 11.21.3 and 12.2.3 on " +
		"node 26.15.0 in Linux images, and 11.21.3 and 12.2.3 on the owner's machine, each came out as this program " +
		"reads it, and npm 6.14.18 differed in four. A list from ca or cafile replaced the node's lists, " +
		"NODE_EXTRA_CA_CERTS and NODE_USE_SYSTEM_CA included, an intermediate alone in it was refused, ca set to " +
		"nothing trusted nothing, a ca of null in the user's file put the node's lists back over a cafile in the " +
		"global one, a cafile naming no file was passed over, and NODE_TLS_REJECT_UNAUTHORIZED=0 changed nothing. " +
		"Read beside it in npm 12.2.3, workspaces/config/lib - the order of the places, loadEnv, parseField and " +
		"envReplace - and the definitions of ca, cafile and strict-ssl, in ini 7.0.0, lib/ini.js, and in " +
		"npm-registry-fetch 20.0.2, which hands ca and strictSSL on and nothing else about trust. Which npm a " +
		"launcher on PATH starts, and on which node, is read from the launcher: on Windows the npm.cmd Node's " +
		"installer writes, which starts the npm installed under npm's prefix when there is one, and the one npm " +
		"writes for itself, and elsewhere a link to npm's bin/npm-cli.js and the node its first line names. Not " +
		"followed: the project's .npmrc and the directory npm is started in, which belong to whoever types the " +
		"command - cmd.exe also looks there for node before PATH - and an npm older than 8.",
	FixSource: Measured,
	FixEvidence: "Measured 2026-12-15 with probe S43: a root in the file cafile named was trusted by every npm " +
		"measured, so the command appends the certificate to that file, which npm reads whole each time it starts. " +
		"A list written as ca in a configuration file gets no command. An npm on its node's lists takes the node " +
		"row's commands, and S43 measured both reaching npm: a root in the file NODE_EXTRA_CA_CERTS named, and " +
		"one in the platform's store under NODE_USE_SYSTEM_CA=1.",
}

// yarnDescriptor is the entry of the registry in descriptor.go for yarn - ADR177.
var yarnDescriptor = Descriptor{
	ID:      report.RuntimeYarn,
	Runtime: report.RuntimeYarn,
	AskedBy: report.RuntimeNode,
	TrustSource: "what each yarn on PATH trusts, as its settings decide - the lists of the node it runs on, unless a " +
		"setting gives it a list of its own, which then replaces them whole, and no list at all when its check is " +
		"turned off; yarn 1 is read from .yarnrc and .npmrc files and the yarn_ and npm_config_ variables, yarn 4 " +
		"from .yarnrc.yml and the YARN_ variables, and only a self-signed certificate ends a chain",
	Source: Measured,
	Evidence: "Measured 2026-12-21 with probe S45, about ninety cases for each release with a request over loopback " +
		"as the signal: yarn 1.22.22 and 4.19.0 on node 26.15.0, in a Linux image and on the owner's machine, and " +
		"on 2026-12-22 this program's row for each case agreed with what that yarn did or was unknown, but for the " +
		"project's files named below. A list of its own replaced the node's lists, NODE_EXTRA_CA_CERTS included, and " +
		"NODE_TLS_REJECT_UNAUTHORIZED=0 installed nothing with either. yarn 1 took cafile over ca, from a .yarnrc " +
		"before an .npmrc, and ignored strict-ssl=false in an .npmrc. yarn 4 read no .npmrc, stopped on a file its " +
		"httpsCaFilePath named that was not there, and stopped on YARN_CAFILE. yarn 2.4.2 and 3.8.7 name the same " +
		"setting caFilePath and differed in seventeen cases, so their rows are unknown. Read beside it in yarn " +
		"1.22.22, src/registries and src/rc.js, and in yarn 4.19.0, yarnpkg-core/sources/Configuration.ts and " +
		"httpUtils.ts. No yarn is run, because one may download another release first: which yarn a launcher on " +
		"PATH starts, and on which node, is read from the launcher and the package.json beside it. A yarn started " +
		"by Corepack is the one each project names, so its row takes its node's answer only while no setting on " +
		"this machine changes that for any release. Not followed: the project's files and the directories above " +
		"it, which belong to whoever types the command.",
	FixSource: Measured,
	FixEvidence: "Measured 2026-12-21 with probe S45: a root in the file cafile named was trusted by yarn 1.22.22, and " +
		"one in the file httpsCaFilePath named by yarn 4.19.0, so the command appends the certificate to that " +
		"file, which yarn reads whole each time it starts. A list written as ca in a configuration file gets no " +
		"command. A yarn on its node's lists takes the node row's commands, and S45 measured both reaching it.",
}

// pnpmDescriptor is the entry of the registry in descriptor.go for pnpm - ADR177.
var pnpmDescriptor = Descriptor{
	ID:      report.RuntimePnpm,
	Runtime: report.RuntimePnpm,
	AskedBy: report.RuntimeNode,
	TrustSource: "what each pnpm on PATH trusts, as its settings decide - through pnpm 11 the lists of the node it " +
		"runs on, and from pnpm 12, a program of its own, this machine's store and the file NODE_EXTRA_CA_CERTS " +
		"names, unless ca or cafile gives it a list of its own, and no list at all when its check is turned off; " +
		"read from .npmrc, pnpm's own rc, auth.ini and config.yaml, and the npm_config_ and pnpm_config_ variables",
	Source: Measured,
	Evidence: "Measured 2026-12-21 with probe S45, about a hundred cases for each release with a request over loopback " +
		"as the signal: pnpm 10.34.10, 11.29.1 and 12.30.1 on node 26.15.0, in a Linux image and on the owner's " +
		"machine, with pnpm 9.15.9 answering as 10 did in every case and 8.15.9 in all but two, and on 2026-12-22 " +
		"this program's row for each case agreed with what that pnpm did or was unknown, but for the project's " +
		"files named below. Through pnpm 11 a list of its own replaced the node's lists, NODE_EXTRA_CA_CERTS included, and an " +
		"intermediate alone in it was refused. pnpm 12 trusted the platform's store, which none before it did, " +
		"put ca and cafile together in its place, kept NODE_EXTRA_CA_CERTS beside either, took an intermediate " +
		"alone on Linux and not on Windows, and refused a server whose own certificate says it is an authority, on " +
		"Windows only beside a ca or cafile. Read beside it in pnpm 11.29.1, config/reader/src, and 12.30.1, pnpm/crates, " +
		"config/src and network/src. No pnpm is run, because one may download another release first: which pnpm a " +
		"launcher on PATH starts, and on which node, is read from the launcher and the package.json beside it. A " +
		"pnpm started by Corepack is the one each project names, and its row is unknown. Not followed: the " +
		"project's files, which belong to whoever types the command, and a list given to one registry alone.",
	FixSource: Measured,
	FixEvidence: "Measured 2026-12-21 with probe S45: a root in the file cafile named was trusted by every pnpm " +
		"measured, so the command appends the certificate to that file, which pnpm reads whole each time it " +
		"starts. A list written as ca alone gets no command. A pnpm on its node's lists takes the node row's " +
		"commands, and one on this machine's store takes the platform row's: a root there was trusted by pnpm " +
		"12.30.1 on Linux. Adding one to the Windows store was not measured, because that needs the owner at the " +
		"machine.",
}
