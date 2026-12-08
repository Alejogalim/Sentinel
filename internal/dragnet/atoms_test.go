package dragnet

import "testing"

// TestPromptAtomsNormaliseWhitespace: a prompt line hashes the same however a
// build re-indents it, and the longest line comes first.
func TestPromptAtomsNormaliseWhitespace(t *testing.T) {
	out := promptAtoms("  Be   kind ", "x", "")
	if len(out) != 2 {
		t.Fatalf("atoms = %v, want two (empty line dropped)", out)
	}
	if out[0].Hash != atomHash("Be kind") || out[0].Kind != "prompt" {
		t.Fatalf("first atom = %+v, want the normalised longest line", out[0])
	}
}

// TestAtomsFoundInReindentedLiteral: a prompt line written as a string literal in
// a minified build is found, even though its surrounding whitespace changed.
func TestAtomsFoundInReindentedLiteral(t *testing.T) {
	text := "function f() {\n    return  \"Be kind to users\";\n}"
	found := AtomsFound(text, map[string]bool{atomHash("Be kind to users"): true})
	if !found[atomHash("Be kind to users")] {
		t.Fatalf("literal not found: %v", found)
	}
}

// TestAtomsFoundSecretToken: a secret value inside a minified assignment is a
// token of the build and is found.
func TestAtomsFoundSecretToken(t *testing.T) {
	value := "sk-" + "proj" + "Abc123"
	found := AtomsFound(`a="`+value+`";b=1`, map[string]bool{atomHash(value): true})
	if !found[atomHash(value)] {
		t.Fatalf("token not found: %v", found)
	}
}

// TestAtomsFoundInDecides: a secret, prompt or sourcemap is present when any atom
// is; a logic finding needs at least half of its constants, so one coincident
// number does not hold it open.
func TestAtomsFoundInDecides(t *testing.T) {
	secret := []Atom{{Kind: "secret", Hash: "s1"}}
	if !AtomsFoundIn(secret, map[string]bool{"s1": true}) {
		t.Fatal("secret atom present must count")
	}
	logic := []Atom{{Kind: "logic", Hash: "a"}, {Kind: "logic", Hash: "b"}, {Kind: "logic", Hash: "c"}, {Kind: "logic", Hash: "d"}}
	if AtomsFoundIn(logic, map[string]bool{"a": true}) {
		t.Fatal("one of four logic constants must not count")
	}
	if !AtomsFoundIn(logic, map[string]bool{"a": true, "b": true}) {
		t.Fatal("half of four logic constants must count")
	}
	if AtomsFoundIn(nil, map[string]bool{"a": true}) {
		t.Fatal("no atoms must not count")
	}
}

// TestSecretFingerprintSurvivesRename: a secret keeps its fingerprint when the
// variable around it is renamed (same value atom), and changes when the value does.
func TestSecretFingerprintSurvivesRename(t *testing.T) {
	base := Finding{Category: CatSecret, Location: Location{File: "src/config.ts", Line: 3}, Evidence: "OPENAI_KEY=[SECRET]", Atoms: []Atom{{Kind: "secret", Hash: "v1"}}}
	renamed := base
	renamed.Evidence = "OPENAI_TOKEN=[SECRET]"
	if Fingerprint(base) != Fingerprint(renamed) {
		t.Fatal("renamed variable with the same value must keep the fingerprint")
	}
	rotated := base
	rotated.Atoms = []Atom{{Kind: "secret", Hash: "v2"}}
	if Fingerprint(base) == Fingerprint(rotated) {
		t.Fatal("a different value must change the fingerprint")
	}
}
