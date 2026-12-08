package dragnet

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

// decodeKey is a provider-shaped key built at runtime, so no literal reaches the source.
var decodeKey = "sk" + "-ant-api03-" + strings.Repeat(alnum8, 10)

func hexEscaped(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		b.WriteString(`\x` + strconv.FormatInt(int64(c)+0x100, 16)[1:])
	}
	return b.String()
}

func charCodeCall(s string) string {
	parts := make([]string, 0, len(s))
	for _, c := range []byte(s) {
		parts = append(parts, strconv.Itoa(int(c)))
	}
	return "String.fromCharCode(" + strings.Join(parts, ", ") + ")"
}

func TestDecodedSecretFindings(t *testing.T) {
	half := len(decodeKey) / 2
	loc := func(line int) Location { return Location{File: "src/app.ts", Line: line} }
	cases := []struct {
		name string
		text string
		rule string // the decoded finding's rule; empty means no finding
		line int
	}{
		{
			name: "base64 via atob",
			text: `const k = atob("` + base64.StdEncoding.EncodeToString([]byte(decodeKey)) + `");`,
			rule: "Anthropic API key+decoded", line: 1,
		},
		{
			name: "base64 via Buffer.from",
			text: "const k = Buffer.from(\"" + base64.StdEncoding.EncodeToString([]byte(decodeKey)) + "\", 'base64').toString();",
			rule: "Anthropic API key+decoded", line: 1,
		},
		{
			name: "hex escapes in a literal",
			text: `const k = "` + hexEscaped(decodeKey) + `";`,
			rule: "Anthropic API key+decoded", line: 1,
		},
		{
			name: "charcode call",
			text: `const k = ` + charCodeCall(decodeKey) + `;`,
			rule: "Anthropic API key+decoded", line: 1,
		},
		{
			name: "concatenation split across lines reports the first line",
			text: "const a = 1;\nconst k = \"" + decodeKey[:half] + "\" +\n  \"" + decodeKey[half:] + "\";",
			rule: "Anthropic API key+decoded", line: 2,
		},
		{
			name: "base64 of ordinary text",
			text: `const greeting = atob("` + base64.StdEncoding.EncodeToString([]byte("hello world, nothing to see here")) + `");`,
		},
		{
			name: "concatenation of ordinary words",
			text: `const label = "Hello, " + "world, this is fine";`,
		},
		{
			name: "short charcode run",
			text: `const hi = String.fromCharCode(72, 101, 108, 108, 111);`,
		},
		{
			name: "atob of text that is not base64",
			text: `const x = atob("not base64 at all!!");`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := decodedSecretFindings(c.text, loc)
			if c.rule == "" {
				if len(fs) != 0 {
					t.Fatalf("want no finding, got %+v", fs)
				}
				return
			}
			if len(fs) != 1 {
				t.Fatalf("want exactly one finding, got %d: %+v", len(fs), fs)
			}
			f := fs[0]
			if f.Rule != c.rule || f.Location.Line != c.line {
				t.Fatalf("got rule %q line %d, want %q line %d", f.Rule, f.Location.Line, c.rule, c.line)
			}
			if f.Autofix {
				t.Fatal("a decoded value is not in the file, so the finding must not be autofixable")
			}
		})
	}
}

func TestDecodeSpansSpendsBudget(t *testing.T) {
	pad := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 40<<10)))
	text := strings.Repeat(`atob("`+pad+`");`+"\n", 4)
	budget := decodeMaxBytes
	spans := decodeSpans(text, &budget)
	if len(spans) != 1 {
		t.Fatalf("four 40 KiB spans under a 64 KiB budget: want 1 span, got %d", len(spans))
	}
	if budget != decodeMaxBytes-len(spans[0].value) {
		t.Fatalf("budget not spent: left %d", budget)
	}
}
