package dragnet

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// promptShapeRes are the places a model API takes a system prompt in code. The
// capture is the text that follows: a string literal, a template literal, or an
// identifier that holds one. Each shape has its own rule id.
var promptShapeRes = []struct {
	rule string
	re   *regexp.Regexp
}{
	{"prompt.messages", regexp.MustCompile(`role\s*:\s*['"]system['"][^{}]{0,200}?\bcontent\s*:\s*`)},
	{"prompt.system_param", regexp.MustCompile(`\bsystem\s*:\s*`)},
	{"prompt.system_instruction", regexp.MustCompile(`systemInstruction\s*:\s*(?:\{\s*parts\s*:\s*\[\s*\{\s*text\s*:\s*)?`)},
	{"prompt.langchain_template", regexp.MustCompile(`\[\s*['"]system['"]\s*,\s*|SystemMessagePromptTemplate\.fromTemplate\(\s*`)},
	{"prompt.langchain_message", regexp.MustCompile(`new SystemMessage\(\s*`)},
	{"prompt.responses_instructions", regexp.MustCompile(`\binstructions\s*:\s*`)},
}

// promptIdentRe matches a bare identifier, possibly dotted, that a shape may
// pass instead of a literal.
var promptIdentRe = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*`)

// promptMinBody is the shortest instruction block a shape rule reads. Shorter
// strings are labels and one-line hints, not a system prompt.
const promptMinBody = 60

// promptShapeFindings reports system prompts passed to a model API in a file.
// The body must hold a role statement, not UI copy, and an instruction cue
// anywhere in it. Unlike the line rule, the cue may sit far from the role line,
// because a prompt block is read as a whole.
func promptShapeFindings(text string, loc func(line int) Location) []Finding {
	var out []Finding
	for _, s := range promptShapeRes {
		for _, m := range s.re.FindAllStringIndex(text, -1) {
			body, ok := promptBodyAt(text, m[1])
			if !ok {
				continue
			}
			role := promptRe.FindString(body)
			if role == "" || promptUIRe.MatchString(role) || !promptCueRe.MatchString(body) {
				continue
			}
			out = append(out, Finding{
				Severity: High,
				Category: CatPrompt,
				Rule:     s.rule,
				Location: loc(lineAt(text, m[0])),
				Evidence: redactEvidence(role),
				Why:      "Your system prompt ships with the app; anyone can reuse or jailbreak it.",
				Fix:      "Move prompt assembly to the server and send only the user's text.",
				Autofix:  false,
				Atoms:    promptBodyAtoms(body),
			})
		}
	}
	return out
}

// promptBodyAt returns the prompt text that starts at off: a string or template
// literal, or an identifier resolved to one in the same file. It returns false
// when the text is shorter than promptMinBody or is not a literal.
func promptBodyAt(text string, off int) (string, bool) {
	rest := strings.TrimLeft(text[off:], " \t\r\n")
	if rest == "" {
		return "", false
	}
	if rest[0] != '"' && rest[0] != '\'' && rest[0] != '`' {
		id := promptIdentRe.FindString(rest)
		if id == "" {
			return "", false
		}
		lit := constLiteral(text, id)
		if lit == "" {
			return "", false
		}
		rest = lit
	}
	m := stringLitRe.FindStringSubmatch(rest)
	if m == nil {
		return "", false
	}
	body := m[1] + m[2] + m[3]
	body = escapeNewlines.Replace(body)
	if len(body) < promptMinBody {
		return "", false
	}
	return body, true
}

// constDeclRe finds a declaration that binds a name to a value, so an
// identifier in a shape can be followed to its literal.
func constDeclRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`\b(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*(?::[^=\n]*)?=\s*`)
}

// constLiteral returns the text that follows the first declaration of name in
// text, or "" when name is not declared with a literal.
func constLiteral(text, name string) string {
	loc := constDeclRe(name).FindStringIndex(text)
	if loc == nil {
		return ""
	}
	return text[loc[1]:]
}

// promptBodyAtoms are the three longest lines of a prompt block, one atom each.
func promptBodyAtoms(body string) []Atom {
	var lines []string
	for _, s := range strings.Split(body, "\n") {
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

// promptFileExts are the formats a shipped prompt file uses.
var promptFileExts = map[string]bool{".prompt": true, ".md": true, ".txt": true}

// promptFileMinChars is the shortest shipped prompt file read. A one-line hint
// is not a system prompt.
const promptFileMinChars = 300

// promptImperativeRe matches a line that opens with an instruction verb, the
// shape a system prompt's rules take.
var promptImperativeRe = regexp.MustCompile(`(?im)^\s*(?:[-*]\s*)?(?:always|never|do not|don't|respond|answer|keep|use|only|must|avoid|refuse|ensure|include|reply|write|format)\b`)

// promptFileApplies reports whether a file is a shipped prompt file: a prompt
// extension under a public or src folder, not docs, tests or locale copy.
func promptFileApplies(rel string) bool {
	if rel == "" {
		return false
	}
	ext := strings.ToLower(path.Ext(rel))
	if !promptFileExts[ext] || expIsLocalePath(rel) || isTestOrExamplePath(rel) {
		return false
	}
	base := strings.ToLower(path.Base(rel))
	if strings.HasPrefix(base, "readme") || strings.Contains(strings.ToLower(rel), "/docs/") {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "public" || seg == "src" {
			return true
		}
	}
	return false
}

// promptFileFindings reports a shipped prompt file: a long text file with a
// role statement that is not UI copy and at least two instruction lines.
func promptFileFindings(rel, text string, loc func(line int) Location) []Finding {
	if !promptFileApplies(rel) || len(text) < promptFileMinChars {
		return nil
	}
	role := promptRe.FindString(text)
	if role == "" || promptUIRe.MatchString(role) {
		return nil
	}
	if len(promptImperativeRe.FindAllStringIndex(text, 2)) < 2 {
		return nil
	}
	return []Finding{{
		Severity: High,
		Category: CatPrompt,
		Rule:     "prompt.file",
		Location: loc(1),
		Evidence: redactEvidence(role),
		Why:      "Your system prompt ships with the app; anyone can reuse or jailbreak it.",
		Fix:      "Move prompt assembly to the server and send only the user's text.",
		Autofix:  false,
		Atoms:    promptBodyAtoms(text),
	}}
}
