package dragnet

import (
	"context"
	"testing"
)

// shellBody is browser code: its console.log ships to the user.
const shellBody = `export const Shell = () => { console.log("mounted"); return null }
`

func scanTree(t *testing.T, files map[string]string) []Finding {
	t.Helper()
	rep, err := ScanFolder(context.Background(), writeTree(t, files))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return rep.Findings
}

// filesWith lists the files that hold a finding of category c, in report order.
func filesWith(fs []Finding, c Category) []string {
	var out []string
	for _, f := range fs {
		if f.Category == c {
			out = append(out, f.Location.File)
		}
	}
	return out
}

// assertOnlySecrets fails when file carries anything but secrets, and when it
// carries no secret at all: a key in tooling is still a leak.
func assertOnlySecrets(t *testing.T, fs []Finding, file string) {
	t.Helper()
	secrets := 0
	for _, f := range fs {
		if f.Location.File != file {
			continue
		}
		if f.Category != CatSecret {
			t.Errorf("%s reported %s: %+v", file, f.Category, f)
			continue
		}
		secrets++
	}
	if secrets == 0 {
		t.Errorf("%s: no secret reported, want the key it carries", file)
	}
}

// A Horus-shaped project: the connectors scripts run cli.ts and write-schema.ts
// in a terminal, so their console output and route strings never reach a browser.
func TestToolingScriptsAreNotClientExposure(t *testing.T) {
	fs := scanTree(t, map[string]string{
		"connectors/package.json":        `{"name":"connectors","scripts":{"check":"node src/cli.ts","schema":"node src/write-schema.ts"}}`,
		"connectors/src/cli.ts":          serverScopeBody,
		"connectors/src/write-schema.ts": serverScopeBody,
		"apps/desktop/src/app/Shell.tsx": shellBody,
	})
	assertOnlySecrets(t, fs, "connectors/src/cli.ts")
	assertOnlySecrets(t, fs, "connectors/src/write-schema.ts")
	if got := filesWith(fs, CatDebug); len(got) != 1 || got[0] != "apps/desktop/src/app/Shell.tsx" {
		t.Errorf("debug_artifact files = %v, want only apps/desktop/src/app/Shell.tsx", got)
	}
}

// A shebang makes a file a command, wherever it sits. A tooling folder does the
// same without one. Neither may keep a client finding, and a stray map there is
// not a shipped source map.
func TestToolingShebangAndToolsFolderKeepOnlySecrets(t *testing.T) {
	fs := scanTree(t, map[string]string{
		"tools/x.ts":     "#!/usr/bin/env node\n" + serverScopeBody,
		"src/run.ts":     "#!/usr/bin/env node\n" + serverScopeBody,
		"tools/x.js.map": `{"version":3}`,
		"src/plain.ts":   serverScopeBody,
	})
	assertOnlySecrets(t, fs, "tools/x.ts")
	assertOnlySecrets(t, fs, "src/run.ts")
	for _, f := range fs {
		if f.Location.File == "tools/x.js.map" {
			t.Errorf("tooling map reported: %+v", f)
		}
	}
	// Control: the same body without a shebang or tooling folder is client code.
	if got := filesWith(fs, CatDebug); len(got) != 1 || got[0] != "src/plain.ts" {
		t.Errorf("control debug_artifact files = %v, want only src/plain.ts", got)
	}
}

// A package.json that does not parse names nothing and must not stop the scan.
func TestToolingMalformedPackageJSONIsIgnored(t *testing.T) {
	fs := scanTree(t, map[string]string{
		"connectors/package.json": `{"scripts": {"check": "node src/cli.ts"`,
		"connectors/src/cli.ts":   shellBody,
	})
	if got := filesWith(fs, CatDebug); len(got) != 1 || got[0] != "connectors/src/cli.ts" {
		t.Errorf("debug_artifact files = %v, want connectors/src/cli.ts (nothing marked)", got)
	}
}

// Dev servers and bundlers run browser code, so their scripts mark nothing.
func TestToolingDevServerScriptsMarkNothing(t *testing.T) {
	fs := scanTree(t, map[string]string{
		"web/package.json": `{"scripts":{"dev":"vite","start":"next dev","bundle":"webpack --mode production","pack":"bun build src/app.ts --outdir out"}}`,
		"web/src/app.ts":   shellBody,
	})
	if got := filesWith(fs, CatDebug); len(got) != 1 || got[0] != "web/src/app.ts" {
		t.Errorf("debug_artifact files = %v, want web/src/app.ts", got)
	}
}

// A bin entry names a command; a script may leave off the extension and put
// env assignments and flags before the file.
func TestToolingBinAndExtensionlessScriptMark(t *testing.T) {
	fs := scanTree(t, map[string]string{
		"pkg/package.json": `{"bin":"lib/cli.js","scripts":{"seed":"NODE_ENV=dev tsx watch --env-file=.env src/seed"}}`,
		"pkg/lib/cli.js":   shellBody,
		"pkg/src/seed.ts":  shellBody,
		"pkg/src/app.ts":   shellBody,
	})
	if got := filesWith(fs, CatDebug); len(got) != 1 || got[0] != "pkg/src/app.ts" {
		t.Errorf("debug_artifact files = %v, want only pkg/src/app.ts", got)
	}
}
