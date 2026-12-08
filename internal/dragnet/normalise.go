package dragnet

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The decode pass reverses how provider keys are hidden in code that ships to a
// browser: string concatenation, \x and \u escapes, atob and Buffer base64, and
// String.fromCharCode. The named provider rules then run on the decoded text.
// The entropy pass never does. The decoded value is not in the file, so its
// finding is never autofixable and its Rule carries decodedSuffix.
const (
	// decodeMaxBytes caps the decoded text one file may produce, across layers.
	decodeMaxBytes = 64 << 10
	// decodeMaxLayers caps nested decoding, e.g. base64 inside an escape.
	decodeMaxLayers = 2
	decodedSuffix   = "+decoded"
)

// strLit is one JavaScript string literal kept on a single line.
const strLit = `"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`

var (
	strLitRe       = regexp.MustCompile(strLit)
	concatLitsRe   = regexp.MustCompile(`(?:` + strLit + `)(?:\s*\+\s*(?:` + strLit + `))+`)
	atobRe         = regexp.MustCompile(`\batob\(\s*(?:` + strLit + `)\s*\)`)
	bufferFromRe   = regexp.MustCompile(`\bBuffer\.from\(\s*(?:` + strLit + `)\s*,\s*(?:` + strLit + `)\s*\)`)
	fromCharCodeRe = regexp.MustCompile(`\bString\.fromCharCode\(\s*\d+(?:\s*,\s*\d+)*\s*\)`)
	charCodeNumRe  = regexp.MustCompile(`\d+`)
)

// decodeSpan is one encoded expression and the value it decodes to.
type decodeSpan struct {
	start, end int
	value      string
}

type decoder struct {
	re  *regexp.Regexp
	dec func(match string) (string, bool)
}

var decoders = []decoder{
	{concatLitsRe, decodeConcat},
	{atobRe, decodeAtob},
	{bufferFromRe, decodeBufferFrom},
	{fromCharCodeRe, decodeCharCodes},
	{strLitRe, decodeEscapedLiteral},
}

// decodedSecretFindings runs the named provider rules on text after decoding its
// hidden forms. A finding lands on the line the encoded expression starts on.
func decodedSecretFindings(text string, loc func(line int) Location) []Finding {
	var out []Finding
	budget := decodeMaxBytes
	cur := text
	for layer := 0; layer < decodeMaxLayers; layer++ {
		spans := decodeSpans(cur, &budget)
		if len(spans) == 0 {
			break
		}
		next, starts := rewriteSpans(cur, spans)
		lines := strings.Split(next, "\n")
		for i, ln := range starts {
			if i > 0 && starts[i-1] == ln {
				continue
			}
			prev := ""
			if ln > 0 {
				prev = lines[ln-1]
			}
			fs, _ := scanNamedSecrets(lines[ln], prev, loc(ln+1))
			for _, f := range fs {
				f.Rule += decodedSuffix
				f.Autofix = false
				out = append(out, f)
			}
		}
		cur = next
	}
	return out
}

// decodeSpans finds the encoded expressions in text that decode to a plain value,
// non-overlapping, earliest first. It spends the decoded bytes from budget and
// skips a span that would overdraw it.
func decodeSpans(text string, budget *int) []decodeSpan {
	var cands []decodeSpan
	for _, d := range decoders {
		for _, ix := range d.re.FindAllStringIndex(text, -1) {
			v, ok := d.dec(text[ix[0]:ix[1]])
			if !ok || !plainValue(v) {
				continue
			}
			cands = append(cands, decodeSpan{start: ix[0], end: ix[1], value: v})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].start != cands[j].start {
			return cands[i].start < cands[j].start
		}
		return cands[i].end > cands[j].end
	})
	var out []decodeSpan
	last := 0
	for _, c := range cands {
		if c.start < last || len(c.value) > *budget {
			continue
		}
		*budget -= len(c.value)
		out = append(out, c)
		last = c.end
	}
	return out
}

// rewriteSpans replaces each span with its value as a double-quoted literal and
// keeps every newline, so line numbers hold. It returns the new text and the
// 0-based line each span starts on, ascending.
func rewriteSpans(text string, spans []decodeSpan) (string, []int) {
	var b strings.Builder
	starts := make([]int, 0, len(spans))
	prev, line := 0, 0
	for _, s := range spans {
		gap := text[prev:s.start]
		b.WriteString(gap)
		line += strings.Count(gap, "\n")
		starts = append(starts, line)
		b.WriteString(`"` + s.value + `"`)
		n := strings.Count(text[s.start:s.end], "\n")
		b.WriteString(strings.Repeat("\n", n))
		line += n
		prev = s.end
	}
	b.WriteString(text[prev:])
	return b.String(), starts
}

// plainValue reports whether a decoded value can sit inside a double-quoted
// literal on one line without changing its meaning.
func plainValue(v string) bool {
	return utf8.ValidString(v) && !strings.ContainsAny(v, "\n\r\"'`\\")
}

func decodeConcat(m string) (string, bool) {
	var b strings.Builder
	for _, lit := range strLitRe.FindAllString(m, -1) {
		v, ok := unescapeLiteral(lit[1 : len(lit)-1])
		if !ok {
			return "", false
		}
		b.WriteString(v)
	}
	return b.String(), true
}

func decodeEscapedLiteral(lit string) (string, bool) {
	body := lit[1 : len(lit)-1]
	if !strings.Contains(body, `\x`) && !strings.Contains(body, `\u`) {
		return "", false
	}
	return unescapeLiteral(body)
}

func decodeAtob(m string) (string, bool) {
	lit := strLitRe.FindString(m)
	return decodeBase64Body(lit[1 : len(lit)-1])
}

func decodeBufferFrom(m string) (string, bool) {
	lits := strLitRe.FindAllString(m, -1)
	if len(lits) != 2 || lits[1] != `"base64"` && lits[1] != `'base64'` {
		return "", false
	}
	return decodeBase64Body(lits[0][1 : len(lits[0])-1])
}

func decodeCharCodes(m string) (string, bool) {
	nums := charCodeNumRe.FindAllString(m, -1)
	if len(nums) < 8 {
		return "", false
	}
	var b strings.Builder
	for _, n := range nums {
		v, err := strconv.ParseUint(n, 10, 8)
		if err != nil || v < 0x20 || v > 0x7e {
			return "", false
		}
		b.WriteByte(byte(v))
	}
	return b.String(), true
}

func decodeBase64Body(s string) (string, bool) {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || !utf8.Valid(raw) {
		return "", false
	}
	return string(raw), true
}

// unescapeLiteral resolves \x, \u and the common one-character escapes in a
// literal body. Any other escape gives up: the body is then not a plain value.
func unescapeLiteral(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		i++
		switch s[i] {
		case 'x':
			if i+3 > len(s) {
				return "", false
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", false
			}
			b.WriteByte(byte(v))
			i += 2
		case 'u':
			if i+1 < len(s) && s[i+1] == '{' {
				end := strings.IndexByte(s[i+2:], '}')
				if end < 0 {
					return "", false
				}
				v, err := strconv.ParseUint(s[i+2:i+2+end], 16, 32)
				if err != nil || !utf8.ValidRune(rune(v)) {
					return "", false
				}
				b.WriteRune(rune(v))
				i += 2 + end
			} else {
				if i+5 > len(s) {
					return "", false
				}
				v, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
				if err != nil || !utf8.ValidRune(rune(v)) {
					return "", false
				}
				b.WriteRune(rune(v))
				i += 4
			}
		case '\\', '\'', '"', '`', '/':
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		default:
			return "", false
		}
	}
	return b.String(), true
}
