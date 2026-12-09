package tripwire

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// seedArrayRe finds a const array literal in source, the binding name captured.
var seedArrayRe = regexp.MustCompile(`(?m)^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*\[`)

// isReservedJSName filters the consts that are not a data list: a route table, a
// theme or a config object is not where records live.
func isReservedJSName(name string) bool {
	lower := strings.ToLower(name)
	for _, bad := range []string{"route", "nav", "theme", "style", "props", "state", "ref"} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return false
}

// A TypeScript app keeps its seed data where a JSON app keeps a file: in a
// const array of objects beside the store that reads it. That array is the app's
// own records, so a record mark is shaped from it exactly as it would be from a
// JSON file — this is the reader that gets the rows out.
//
// It parses only what a data literal contains: a flat object of `key: value`
// pairs whose values are strings, numbers or booleans. A field whose value is an
// expression (`new Date(now - 9 * DAY)`) is dropped, and a row with fewer than two
// readable fields is dropped with it: a record built from a half-parsed row would
// not look like the app's data at all.

// tsArray is one const array literal of objects: the rows it holds and the name
// it is bound to.
type tsArray struct {
	name string
	rows []map[string]any
	keys []string // field order as the literal writes it
}

// findTSArrays lists every const array literal of objects in a source file.
func findTSArrays(body string) []tsArray {
	var out []tsArray
	for _, loc := range seedArrayRe.FindAllStringSubmatchIndex(body, -1) {
		name := body[loc[2]:loc[3]]
		if len(name) < 3 || isReservedJSName(name) {
			continue
		}
		// The match ends at the "["; scan from there to its closing bracket.
		open := loc[1] - 1
		if open < 0 || open >= len(body) || body[open] != '[' {
			continue
		}
		elems, ok := tsArrayElems(body, open)
		if !ok {
			continue
		}
		rows, keys := parseTSRows(elems)
		if len(rows) < 1 {
			continue
		}
		out = append(out, tsArray{name: name, rows: rows, keys: keys})
	}
	return out
}

// tsArrayElems splits the array literal that starts at open into its top-level
// element texts. It scans with string and comment awareness, so a `]` inside a
// string does not end the array.
func tsArrayElems(body string, open int) ([]string, bool) {
	var (
		elems []string
		depth int
		start = open + 1
	)
	for i := open; i < len(body); i++ {
		switch body[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				if i > start {
					elems = append(elems, body[start:i])
				}
				return elems, true
			}
		case '\'', '"', '`':
			end := skipJSString(body, i)
			if end < 0 {
				return nil, false
			}
			i = end
		case '/':
			if i+1 < len(body) && body[i+1] == '/' {
				if nl := strings.IndexByte(body[i:], '\n'); nl >= 0 {
					i += nl
				} else {
					return nil, false
				}
				continue
			}
			if i+1 < len(body) && body[i+1] == '*' {
				end := strings.Index(body[i+2:], "*/")
				if end < 0 {
					return nil, false
				}
				i += 2 + end + 1
				continue
			}
		case ',':
			if depth == 1 {
				elems = append(elems, body[start:i])
				start = i + 1
			}
		}
	}
	return nil, false
}

// skipJSString returns the index of the quote that closes the string starting at
// i, honouring backslash escapes.
func skipJSString(body string, i int) int {
	quote := body[i]
	for j := i + 1; j < len(body); j++ {
		if body[j] == '\\' {
			j++
			continue
		}
		if body[j] == quote {
			return j
		}
	}
	return -1
}

// parseTSRows turns element texts into rows and the field order they use. The
// order is the order the first fully parsed row writes, which is the order the
// literal's author chose.
func parseTSRows(elems []string) ([]map[string]any, []string) {
	var (
		rows []map[string]any
		keys []string
	)
	have := map[string]bool{}
	for _, elem := range elems {
		row := parseTSObject(elem)
		if len(row) < 2 {
			continue
		}
		rows = append(rows, row)
		for _, k := range rowOrder(elem) {
			if _, ok := row[k]; !ok || have[k] {
				continue
			}
			have[k] = true
			keys = append(keys, k)
		}
	}
	return rows, keys
}

// rowOrder lists the keys of an object literal in the order it writes them.
func rowOrder(elem string) []string {
	pairs := tsPairs(elem)
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, p.key)
	}
	return out
}

// tsPair is one `key: value` of an object literal, with the value's source text.
type tsPair struct{ key, value string }

// tsPairs lists an object literal's top-level pairs.
func tsPairs(elem string) []tsPair {
	trimmed := strings.TrimSpace(elem)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil
	}
	inner := trimmed[1 : len(trimmed)-1]
	var (
		out   []tsPair
		depth int
		start int
	)
	flush := func(end int) {
		field := strings.TrimSpace(inner[start:end])
		if field == "" {
			return
		}
		colon := tsTopColon(field)
		if colon < 0 {
			return
		}
		key := strings.TrimSpace(field[:colon])
		key = strings.Trim(key, `"'`)
		if key == "" {
			return
		}
		out = append(out, tsPair{key: key, value: strings.TrimSpace(field[colon+1:])})
	}
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case '\'', '"', '`':
			end := skipJSString(inner, i)
			if end < 0 {
				return out
			}
			i = end
		case ',':
			if depth == 0 {
				flush(i)
				start = i + 1
			}
		}
	}
	flush(len(inner))
	return out
}

// tsTopColon finds the ':' that separates a field's key from its value, skipping
// the one in a ternary or a type annotation deeper in the text.
func tsTopColon(field string) int {
	depth := 0
	for i := 0; i < len(field); i++ {
		switch field[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '\'', '"', '`':
			end := skipJSString(field, i)
			if end < 0 {
				return -1
			}
			i = end
		case ':':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// parseTSObject reads the fields of one object literal whose values are literals.
// A value that is an expression is not guessed at: the field is left out.
func parseTSObject(elem string) map[string]any {
	out := map[string]any{}
	for _, p := range tsPairs(elem) {
		v, ok := tsLiteral(p.value)
		if !ok {
			continue
		}
		out[p.key] = v
	}
	return out
}

// tsLiteral reads one literal value: a quoted string, a number or a boolean.
func tsLiteral(src string) (any, bool) {
	src = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(src), ","))
	if src == "" {
		return nil, false
	}
	if src[0] == '\'' || src[0] == '"' || src[0] == '`' {
		end := skipJSString(src, 0)
		if end < 0 || strings.TrimSpace(src[end+1:]) != "" {
			return nil, false
		}
		body := src[1:end]
		// A template literal with an interpolation is an expression, not data.
		if src[0] == '`' && strings.Contains(body, "${") {
			return nil, false
		}
		return unescapeJS(body), true
	}
	switch src {
	case "true":
		return true, true
	case "false":
		return false, true
	case "null":
		return nil, false
	}
	if n, err := strconv.ParseFloat(src, 64); err == nil {
		return n, true
	}
	return nil, false
}

// unescapeJS resolves the escapes a string literal in TS source can carry.
func unescapeJS(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\\', '\'', '"', '`':
			b.WriteByte(s[i])
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// tsRecordSource is the app's TS or JS data literal, when it keeps its records
// there instead of in a JSON file.
func (v *vocab) tsRecordSource() (*recordSource, error) {
	if v.root == "" {
		return nil, fmt.Errorf("tripwire: this app has no source folder to read records from")
	}
	for _, rel := range v.tsDataCandidates() {
		body, ok := readText(v.root, rel)
		if !ok {
			continue
		}
		for _, arr := range findTSArrays(body) {
			if len(arr.rows) == 0 {
				continue
			}
			return &recordSource{
				rows:  arr.rows,
				keys:  arr.keys,
				file:  rel,
				array: arr.name,
			}, nil
		}
	}
	return nil, fmt.Errorf("tripwire: this app keeps no array of records in its source")
}

// tsDataCandidates lists the source files a data literal is likely to live in.
func (v *vocab) tsDataCandidates() []string {
	var out []string
	seen := map[string]bool{}
	add := func(rel string) {
		if rel == "" || seen[rel] {
			return
		}
		seen[rel] = true
		out = append(out, rel)
	}
	add(v.storageFile())
	add(v.helper)
	for _, cand := range []string{"src/lib/data.ts", "src/data.ts", "src/lib/db.ts", "src/store.ts", "src/lib/store.ts"} {
		add(cand)
	}
	for _, screen := range v.sample.Screens {
		add(screen)
	}
	add(v.entryFile)
	return out
}
