package dragnet

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

// An atom is one checkable fact a finding carries: a secret's value, a prompt
// line, a logic module's constant or a sourcemap path. Scans record atoms by
// hash only, never by value, and a build is searched for them. Atoms of a
// finding are hashed independently, so a finding is present in a build when its
// atoms are (see AtomsFound).

// atomHash is the first 32 hex characters of sha256 over text.
func atomHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:32]
}

// AtomFor is the atom of a value a caller wants to find in a build later, the
// way a Tripwire mark is looked for. It is the exported form of atomHash: the
// scan side hashes what it found, and this hashes what a caller planted, so the
// two agree without either repeating the hash construction.
func AtomFor(text string) Atom {
	return Atom{Kind: "canary", Hash: atomHash(text)}
}

// secretAtom is the atom of a secret value.
func secretAtom(value string) Atom {
	return Atom{Kind: "secret", Hash: atomHash(value)}
}

// sourcemapAtom is the atom of a sourcemap pointer, the path it names.
func sourcemapAtom(path string) Atom {
	return Atom{Kind: "sourcemap", Hash: atomHash(path)}
}

// normaliseLine collapses whitespace, so a line hashes the same however a build
// re-indents it.
func normaliseLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// promptAtoms are the three longest lines of an instruction block: the matched
// line and its neighbours. Each line is one atom.
func promptAtoms(prev, line, next string) []Atom {
	var lines []string
	for _, s := range []string{prev, line, next} {
		if n := normaliseLine(s); n != "" {
			lines = append(lines, n)
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return len(lines[i]) > len(lines[j]) })
	if len(lines) > 3 {
		lines = lines[:3]
	}
	out := make([]Atom, 0, len(lines))
	for _, n := range lines {
		out = append(out, Atom{Kind: "prompt", Hash: atomHash(n)})
	}
	return out
}

// logicAtoms are the numeric constants of a module, one atom each.
func logicAtoms(text string) []Atom {
	consts := logicConstants(text)
	out := make([]Atom, 0, len(consts))
	for _, c := range consts {
		out = append(out, Atom{Kind: "logic", Hash: atomHash(c)})
	}
	return out
}

// atomTokenRe is a run of characters a secret value, path or constant is made
// of; every such run in a build is a candidate.
var atomTokenRe = regexp.MustCompile(`[A-Za-z0-9_./+=-]{2,}`)

// stringLitRe matches a double-, single- or back-quoted literal's body, so a
// prompt line written as one literal in a build can match its source line.
var stringLitRe = regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|` + "`" + `((?:[^` + "`" + `\\]|\\.)*)` + "`")

var escapeNewlines = strings.NewReplacer(`\n`, "\n", `\t`, "\t")

// AtomsFound reports which of the wanted atom hashes occur in text. A build's
// text is one string; its candidates are its tokens, its whitespace-normalised
// lines and the lines of its string literals.
func AtomsFound(text string, want map[string]bool) map[string]bool {
	found := map[string]bool{}
	if len(want) == 0 {
		return found
	}
	check := func(s string) {
		if h := atomHash(s); want[h] {
			found[h] = true
		}
	}
	for _, tok := range atomTokenRe.FindAllString(text, -1) {
		check(tok)
	}
	for _, line := range strings.Split(text, "\n") {
		if n := normaliseLine(line); n != "" {
			check(n)
		}
	}
	for _, m := range stringLitRe.FindAllStringSubmatch(text, -1) {
		body := m[1] + m[2] + m[3]
		for _, line := range strings.Split(escapeNewlines.Replace(body), "\n") {
			if n := normaliseLine(line); n != "" {
				check(n)
			}
		}
	}
	return found
}

// AtomsFoundIn reports whether a finding with these atoms is present in a
// build: a secret, prompt or sourcemap is present when any atom is; a logic
// finding (many constants) when at least half of them are, so one coincident
// number does not hold a finding open.
func AtomsFoundIn(atoms []Atom, found map[string]bool) bool {
	if len(atoms) == 0 {
		return false
	}
	hits := 0
	for _, a := range atoms {
		if found[a.Hash] {
			hits++
		}
	}
	if atoms[0].Kind == "logic" {
		return hits > 0 && hits*2 >= len(atoms)
	}
	return hits > 0
}
