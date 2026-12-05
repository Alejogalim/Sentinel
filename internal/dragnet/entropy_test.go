package dragnet

import (
	"strings"
	"testing"
)

// These tests are the pass test for context-anchored entropy detection: the
// scan must find a credential that has no recognised prefix, and must invent
// nothing. Every negative below is a shape that really appears in a bundle, a
// lockfile or a stylesheet.

// analyzeCode runs the rules over text as if it came from a shipped script.
func analyzeCode(text string, kind ContentKind) []Finding {
	return analyzeText(text, kind, func(line int) Location {
		return Location{File: "app.js", Line: line}
	})
}

// secretFindings keeps only the category this test cares about.
func secretFindings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Category == CatSecret {
			out = append(out, f)
		}
	}
	return out
}

// isEntropyFinding fingerprints the entropy rule's finding, so a test can tell
// "the prefix rule caught this" from "the entropy rule caught this".
func isEntropyFinding(f Finding) bool {
	return strings.Contains(f.Why, "no recognised prefix")
}

func TestEntropySecretDetection(t *testing.T) {
	tests := []struct {
		name string
		code string
		// wantSecret is how many secret findings the line must produce, and
		// wantEntropy whether the entropy rule must be the one producing it.
		wantSecret  int
		wantEntropy bool
		// value, when set, must never appear in the evidence: it is the secret.
		value string
	}{
		// True positives. None of these names is claimed by the existing
		// "Credential assignment" rule (it only knows api_key/secret_key/
		// access_token/auth_token), so finding them proves the entropy rule
		// works on its own.
		{
			name:        "assigned token",
			code:        `const clientSecret = "Xk9f2Lm4Qp7Rt1Vw3Yz6Ba8Cd0Ef5Gh2"`,
			wantSecret:  1,
			wantEntropy: true,
			value:       "Xk9f2Lm4Qp7Rt1Vw3Yz6Ba8Cd0Ef5Gh2",
		},
		{
			name:        "go const token",
			code:        `const token = "Zq4Jv8Nw2Rx6Ty1Bm5Kc9Ld3Hf7Gs0Pa"`,
			wantSecret:  1,
			wantEntropy: true,
			value:       "Zq4Jv8Nw2Rx6Ty1Bm5Kc9Ld3Hf7Gs0Pa",
		},
		{
			name:        "minified line, no context word",
			code:        `!function(e,t){e.cfg={v:"q7Kd2Lm/Px9Rt4Zw1Nb6Yc3Hf8Gs5Jq+V0="}}`,
			wantSecret:  1,
			wantEntropy: true,
			value:       "q7Kd2Lm/Px9Rt4Zw1Nb6Yc3Hf8Gs5Jq+V0=",
		},
		{
			name:        "value on the line after its name",
			code:        "export const SIGNING_KEY =\n  \"Qd8Lm3Nx7Vb2Rt5Yw9Zc4Ka1Hf6Gs0Pj\"",
			wantSecret:  1,
			wantEntropy: true,
			value:       "Qd8Lm3Nx7Vb2Rt5Yw9Zc4Ka1Hf6Gs0Pj",
		},

		// Negatives: each must produce no secret finding at all.
		{name: "url", code: `const endpoint = "https://api.example.com/v2/notes?limit=20"`},
		{name: "url without scheme", code: `const host = "api.example.com/v2/notes/collection"`},
		{name: "file path", code: `const sock = "/var/lib/sentinel/runtime/cache.sock"`},
		{name: "import path", code: `import x from "github.com/Alejogalim/sentinel/internal/store"`},
		{name: "sha256", code: `const digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"`},
		{name: "uuid", code: `const id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"`},
		{name: "npm integrity hash", code: `"integrity": "sha512-dP4g0UpATLviwEEb46bBaeL5MyW3q7LwqGoaQJvjXGS8tdpxckLtDTI9FBwA5ioVHnYoR2nRqCf1BmlMwbZV5A=="`},
		{name: "css class list", code: `el.className = "flex items-center justify-between rounded"`},
		{name: "camelCase identifier", code: `const fn = "useSpacedRepetitionSchedulerForNotes"`},
		{name: "snake_case chain", code: `const k = "spaced_repetition_scheduler_policy"`},
		{name: "dom id", code: `document.getElementById("app-root-v2-primary-container")`},
		{name: "css module class", code: `el.classList.add("styles_wrapper__Xk9f2")`},
		{name: "english sentence", code: `const copy = "The quick brown fox jumps over the lazy dog and then runs away"`},
		{name: "colour code", code: `const gold = "#E5B45B"`},
		{name: "css colour function", code: `const gold = "rgba(229,180,91,0.92)"`},
		{name: "base64 of words", code: `const note = "SGlkZGVuIHNlY3JldCBtZXNzYWdlIGZvciB0ZXN0aW5n"`},
		{name: "asset file name", code: `const asset = "index-BUdQhDau.js"`},
		{name: "short value", code: `const iv = "aB3kL9"`},

		// A known-prefix secret is the prefix rule's finding, and only once. The
		// value is random enough to qualify for entropy, so the only thing that
		// keeps it from being reported twice is the "already claimed" guard.
		{
			name:        "prefix rule wins",
			code:        `const k = "sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3"`,
			wantSecret:  1,
			wantEntropy: false,
			value:       "sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := secretFindings(analyzeCode(tc.code, KindCode))
			if len(got) != tc.wantSecret {
				t.Fatalf("got %d secret finding(s), want %d: %+v", len(got), tc.wantSecret, got)
			}
			if tc.wantSecret == 0 {
				return
			}
			if tc.wantEntropy != isEntropyFinding(got[0]) {
				t.Fatalf("entropy finding = %v, want %v: %+v", isEntropyFinding(got[0]), tc.wantEntropy, got[0])
			}
			if got[0].Autofix && tc.wantEntropy {
				t.Error("entropy finding claims Autofix: a guessed secret must not be patched automatically")
			}
			// Evidence always carries a placeholder, whatever redaction produced
			// it, and never the raw value.
			if !strings.Contains(got[0].Evidence, "_1]") {
				t.Errorf("evidence %q carries no ai.Redact-style placeholder", got[0].Evidence)
			}
			if tc.value != "" && strings.Contains(got[0].Evidence, tc.value) {
				t.Errorf("evidence leaks the raw value: %q", got[0].Evidence)
			}
			if got[0].Location.Line != 1 && !strings.Contains(tc.code, "\n") {
				t.Errorf("location line = %d, want 1", got[0].Location.Line)
			}
		})
	}
}

// A value inside a .md document is documentation, not shipped code: analyzeText
// must not report it.
func TestEntropySkippedInDocs(t *testing.T) {
	line := `Example: clientSecret = "Xk9f2Lm4Qp7Rt1Vw3Yz6Ba8Cd0Ef5Gh2"`
	if got := secretFindings(analyzeCode(line, KindCode)); len(got) != 1 {
		t.Fatalf("code scan should find the sample value, got %+v", got)
	}
	if got := secretFindings(analyzeCode(line, KindDoc)); len(got) != 0 {
		t.Fatalf("doc scan invented %d secret(s): %+v", len(got), got)
	}
}

// One line, one finding: a value the prefix rule already reported must not be
// reported again by the entropy rule, even when it is random enough to qualify.
func TestEntropyNoDoubleReport(t *testing.T) {
	line := `const k = "sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3"`

	// Guard the premise: without the prefix rule this value is exactly what the
	// entropy rule would report.
	if sh := shapeOf("sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3"); entropyOf("sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3") < entropyMinBits || suppressEntropyValue("sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3", sh) != "" {
		t.Fatal("test value is not an entropy candidate; the guard would not be exercised")
	}

	got := secretFindings(analyzeCode(line, KindCode))
	if len(got) != 1 {
		t.Fatalf("got %d secret findings, want exactly 1 (the prefix rule): %+v", len(got), got)
	}
	if got[0].Severity != Critical || isEntropyFinding(got[0]) {
		t.Fatalf("want the critical prefix finding, got %+v", got[0])
	}
}

// The suppression list is what keeps the scan quiet; pin the reasons so a later
// change cannot quietly drop one.
func TestEntropySuppressionReasons(t *testing.T) {
	tests := []struct{ value, reason string }{
		{"https://api.example.com/v2/notes", "not a credential alphabet"},
		{"flex items-center justify-between", "not a credential alphabet"},
		{"#E5B45B", "not a credential alphabet"},
		{"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "hex"},
		{"3f2504e0-4f89-11d3-9a0c-0305e82c3301", "uuid"},
		{"sha512-dP4g0UpATLviwEEb46bBaeL5MyW3q7LwqGoaQJvjXGS8t", "labels itself"},
		{"/var/lib/sentinel/runtime/cache.sock", "path"},
		{"github.com/Alejogalim/sentinel/internal/store2", "path"},
		{"index-BUdQhDau.js", "file name"},
		{"useSpacedRepetitionSchedulerForNotes", "identifier"},
		{"app-root-v2-primary-container", "word chain"},
		{"styles_wrapper__Xk9f2", "word chain"},
		{"SGlkZGVuIHNlY3JldCBtZXNzYWdlIGZvciB0ZXN0aW5n", "base64 of readable text"},
	}
	for _, tc := range tests {
		why := suppressEntropyValue(tc.value, shapeOf(tc.value))
		if !strings.Contains(why, tc.reason) {
			t.Errorf("suppress(%q) = %q, want it to mention %q", tc.value, why, tc.reason)
		}
	}
	// And the shapes that must still get through.
	for _, v := range []string{"Xk9f2Lm4Qp7Rt1Vw3Yz6Ba8Cd0Ef5Gh2", "acme-8f3a2c9e4b1d6f0a"} {
		if why := suppressEntropyValue(v, shapeOf(v)); why != "" {
			t.Errorf("a generated token must not be suppressed: %q -> %q", v, why)
		}
	}
}

// The literal scanner has to survive minified code: an escaped quote must not
// shift the pairing, or it would report code between two strings as a value.
func TestEntropyLiteralsOn(t *testing.T) {
	line := `a("x\"y");b={apiKey:"Qd8Lm3Nx7Vb2Rt5Yw9Zc4Ka1Hf6Gs0Pj"};c('Zq4Jv8Nw2Rx6Ty1Bm5Kc9Ld3Hf7Gs0Pa')`
	got := literalsOn(line, nil)
	var values []string
	for _, l := range got {
		values = append(values, l.value)
	}
	// The three-character `x"y` is filtered by entropyMinLen, so only the two
	// credential-sized literals come back — and they are the right two, which is
	// the point: the escaped quote did not shift the pairing.
	if len(values) != 2 {
		t.Fatalf("got %d literals %q, want 2", len(values), values)
	}
	if values[0] != "Qd8Lm3Nx7Vb2Rt5Yw9Zc4Ka1Hf6Gs0Pj" || values[1] != "Zq4Jv8Nw2Rx6Ty1Bm5Kc9Ld3Hf7Gs0Pa" {
		t.Fatalf("wrong literals: %q", values)
	}
}

// A line with no quoted literal, or a 2 MB one-line bundle, must stay cheap: the
// length bounds do the work before entropy is ever computed.
func TestEntropySkipsUnquotedAndOversized(t *testing.T) {
	if got := secretFindings(analyzeCode(`const x = someValue + otherValue`, KindCode)); len(got) != 0 {
		t.Fatalf("invented %d secret(s) without a literal: %+v", len(got), got)
	}
	long := `"` + strings.Repeat("aB3kL9mQ2x", 20) + `"` // 200 chars, over entropyMaxLen
	if got := secretFindings(analyzeCode(long, KindCode)); len(got) != 0 {
		t.Fatalf("invented %d secret(s) from an over-long literal: %+v", len(got), got)
	}
}
