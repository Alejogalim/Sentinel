package dragnet

import (
	"encoding/json"
	"os"
	"path"
	"regexp"
	"strings"
)

// Terminal tooling is code a developer runs in a terminal: a CLI, a schema
// writer, a build helper. A browser never receives it, so client-exposure
// findings in it are false positives. A key in it is still a leak.

// packageJSON is the part of a package.json that names the terminal tools a
// project runs. Scripts stay raw so one odd value cannot hide the others.
type packageJSON struct {
	Bin     json.RawMessage            `json:"bin"`
	Scripts map[string]json.RawMessage `json:"scripts"`
}

// commandSeparators split a script into the commands it runs in sequence.
var commandSeparators = strings.NewReplacer("&&", ";", "||", ";", "|", ";")

// envAssignment matches a leading NAME=value that sets an environment variable.
var envAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// wrapperCommands run the command after them, so the script file comes next.
var wrapperCommands = map[string]bool{"npx": true, "cross-env": true}

// nodeValueFlags are node, tsx and ts-node options whose value is the next word,
// so that word is not the script.
var nodeValueFlags = map[string]bool{
	"-r": true, "--require": true, "--import": true, "--loader": true,
	"--experimental-loader": true, "--env-file": true, "--conditions": true, "-C": true,
}

// toolingMarks is the one pre-pass over the walked files. Every package.json in
// the tree names the terminal tools it runs: a bin entry, or a script that runs a
// file with node, tsx, ts-node, bun or deno. The result holds those files' paths
// relative to the scan root, slash-separated. A package.json that does not parse
// names nothing.
func toolingMarks(files []walkedFile) map[string]bool {
	marked := map[string]bool{}
	for _, f := range files {
		if path.Base(f.rel) != "package.json" {
			continue
		}
		body, err := os.ReadFile(f.abs)
		if err != nil {
			continue
		}
		var pkg packageJSON
		if json.Unmarshal(body, &pkg) != nil {
			continue
		}
		dir := path.Dir(f.rel)
		for _, target := range binTargets(pkg.Bin) {
			marked[path.Join(dir, target)] = true
		}
		for _, raw := range pkg.Scripts {
			var command string
			if json.Unmarshal(raw, &command) != nil {
				continue
			}
			for _, seg := range strings.Split(commandSeparators.Replace(command), ";") {
				if target, ok := scriptFile(seg); ok {
					marked[path.Join(dir, target)] = true
				}
			}
		}
	}
	return marked
}

// binTargets reads a package.json bin field: one path, or a map of command name
// to path.
func binTargets(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		if one == "" {
			return nil
		}
		return []string{one}
	}
	var many map[string]string
	if json.Unmarshal(raw, &many) != nil {
		return nil
	}
	targets := make([]string, 0, len(many))
	for _, t := range many {
		if t != "" {
			targets = append(targets, t)
		}
	}
	return targets
}

// scriptFile returns the file one command runs, for the runners that execute a
// file: node, tsx, ts-node, bun and deno. Anything else (vite, next dev, webpack,
// bun build) runs no tooling file, so it marks nothing.
func scriptFile(command string) (string, bool) {
	words := strings.Fields(command)
	for len(words) > 0 && (envAssignment.MatchString(words[0]) || wrapperCommands[words[0]]) {
		words = words[1:]
	}
	if len(words) == 0 {
		return "", false
	}
	switch words[0] {
	case "node":
		return firstFile(words[1:], nodeValueFlags)
	case "tsx", "ts-node":
		rest := words[1:]
		if len(rest) > 0 && rest[0] == "watch" {
			rest = rest[1:]
		}
		return firstFile(rest, nodeValueFlags)
	case "bun":
		rest := words[1:]
		run := len(rest) > 0 && rest[0] == "run"
		if run {
			rest = rest[1:]
		}
		target, ok := firstFile(rest, nil)
		// Without `run`, bun's other subcommands (build, test, install) share the
		// shape of a file, so only a script extension counts as a file there.
		return target, ok && (run || isScriptExt(path.Ext(target)))
	case "deno":
		if len(words) < 2 || words[1] != "run" {
			return "", false
		}
		return firstFile(words[2:], nil)
	}
	return "", false
}

// firstFile returns the first word that is not a flag. A flag in valueFlags takes
// the word after it as its value.
func firstFile(words []string, valueFlags map[string]bool) (string, bool) {
	for i := 0; i < len(words); i++ {
		w := strings.Trim(words[i], `"'`)
		if strings.HasPrefix(w, "-") {
			if valueFlags[w] {
				i++
			}
			continue
		}
		return w, w != ""
	}
	return "", false
}

// isScriptExt reports whether ext is a JS or TS source extension that a script
// may leave off.
func isScriptExt(ext string) bool {
	switch ext {
	case ".ts", ".js", ".mjs", ".cjs", ".mts", ".cts":
		return true
	}
	return false
}

// isToolingPath reports whether rel sits under a folder a project keeps its
// command-line tools in. Only folder names count, not the file's own name.
func isToolingPath(rel string) bool {
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		switch seg {
		case "bin", "tools", "tooling", "cli":
			return true
		}
	}
	return false
}

// isToolingFile reports whether a walked file is terminal tooling: it starts with
// a shebang, sits under a tooling folder, or a package.json runs it. marked holds
// the paths from toolingMarks; a script may leave off the extension.
func isToolingFile(rel string, body []byte, marked map[string]bool) bool {
	if len(body) >= 2 && body[0] == '#' && body[1] == '!' {
		return true
	}
	if isToolingPath(rel) || marked[rel] {
		return true
	}
	if ext := path.Ext(rel); isScriptExt(ext) {
		return marked[strings.TrimSuffix(rel, ext)]
	}
	return false
}
