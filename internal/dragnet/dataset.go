package dragnet

import (
	"sort"
	"strings"
)

// Thresholds for an embedded dataset: one large array of records that ships
// inside client code. A record is an object literal; the array must hold many
// records that share the same fields, so it is a table, not a config.
const (
	datasetMinBytes   = 100 << 10
	datasetMinRecords = 200
	datasetBigRecords = 1000
	datasetBigBytes   = 512 << 10
)

// datasetFindings reports the largest embedded record table in a client file.
// Only one finding per file: the array that holds most of the data. Evidence
// carries counts and field names, never record values. Test, example, locale,
// lockfile, sourcemap and GeoJSON files are not read.
func datasetFindings(rel, text string, loc func(line int) Location) []Finding {
	if isTestOrExamplePath(rel) || expIsLocalePath(rel) || isLockfile(rel) ||
		strings.HasSuffix(strings.ToLower(rel), ".map") || strings.Contains(text, `"FeatureCollection"`) {
		return nil
	}
	var best [2]int
	for _, sp := range bracketSpans(text) {
		if sp[1]-sp[0] > best[1]-best[0] {
			best = sp
		}
	}
	if best[1]-best[0] < datasetMinBytes {
		return nil
	}
	body := text[best[0]+1 : best[1]]
	elems := splitElements(body)
	sig, records, fields := recordShape(body, elems)
	if records < datasetMinRecords || sig == "" || records*100 < len(elems)*90 {
		return nil
	}
	first, last := elems[0], elems[len(elems)-1]
	sev := Low
	if records >= datasetBigRecords || best[1]-best[0] >= datasetBigBytes {
		sev = Medium
	}
	return []Finding{{
		Severity: sev,
		Category: CatLogic,
		Rule:     "dataset.embedded",
		Location: loc(lineAt(text, best[0])),
		Evidence: itoa(records) + " records with the same " + itoa(fields) + " fields in one array",
		Why:      "A record table bundled in client code can be copied whole, without calling your API.",
		Fix:      "Serve the records paged from an authenticated endpoint instead of bundling them.",
		Autofix:  false,
		Atoms: []Atom{
			{Kind: "logic", Hash: atomHash(normaliseLine(body[first[0]:first[1]]))},
			{Kind: "logic", Hash: atomHash(normaliseLine(body[last[0]:last[1]]))},
		},
	}}
}

// recordShape counts the object elements of an array body and the field
// signature shared by most of them. It returns the signature ("" when no
// signature covers at least 90% of the objects), the object count and the
// number of fields in the signature.
func recordShape(body string, elems [][2]int) (sig string, records, fields int) {
	counts := map[string]int{}
	for _, e := range elems {
		s := strings.TrimSpace(body[e[0]:e[1]])
		if !strings.HasPrefix(s, "{") {
			continue
		}
		records++
		counts[objectKeys(s)]++
	}
	modal, top := "", 0
	for k, n := range counts {
		if n > top || (n == top && k < modal) {
			modal, top = k, n
		}
	}
	if modal == "" || top*100 < records*90 {
		return "", records, 0
	}
	fields = strings.Count(modal, ",") + 1
	return modal, records, fields
}

// objectKeys returns the sorted key signature of an object literal: the names
// of its own properties, joined with commas. Nested values are skipped.
func objectKeys(obj string) string {
	var keys []string
	depth := 0
	expect := false
	for i := 0; i < len(obj); {
		if j := skipLiteral(obj, i); j > i {
			if depth == 1 && expect {
				if k := keyUnquoted(obj[i:j]); k != "" && nextIsColon(obj, j) {
					keys = append(keys, k)
				}
			}
			expect = false
			i = j
			continue
		}
		c := obj[i]
		switch {
		case c == '{' || c == '[' || c == '(':
			depth++
			expect = depth == 1
		case c == '}' || c == ']' || c == ')':
			depth--
		case c == ',' && depth == 1:
			expect = true
		case isIdentStart(c) && depth == 1 && expect:
			j := i
			for j < len(obj) && isIdentPart(obj[j]) {
				j++
			}
			if nextIsColon(obj, j) {
				keys = append(keys, obj[i:j])
			}
			expect = false
			i = j
			continue
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		default:
			if depth == 1 {
				expect = false
			}
		}
		i++
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// keyUnquoted returns the name of a quoted key, or "" for a quoted value.
func keyUnquoted(lit string) string {
	if len(lit) < 2 {
		return ""
	}
	return lit[1 : len(lit)-1]
}

// nextIsColon reports whether the first non-space byte at or after i is a colon.
func nextIsColon(s string, i int) bool {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i < len(s) && s[i] == ':'
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || isASCIILetter(c)
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || ('0' <= c && c <= '9')
}

// skipLiteral returns the index just past a string or template literal that
// starts at i, or i when s[i] does not start one. A single or double quoted
// string ends at its quote or at a newline.
func skipLiteral(s string, i int) int {
	if i >= len(s) {
		return i
	}
	q := s[i]
	if q != '"' && q != '\'' && q != '`' {
		return i
	}
	for j := i + 1; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			j++
		case s[j] == q:
			return j + 1
		case s[j] == '\n' && q != '`':
			return j
		}
	}
	return len(s)
}

// skipComment returns the index just past a comment that starts at i, or i
// when none starts there.
func skipComment(s string, i int) int {
	switch {
	case strings.HasPrefix(s[i:], "//"):
		if k := strings.IndexByte(s[i:], '\n'); k >= 0 {
			return i + k
		}
		return len(s)
	case strings.HasPrefix(s[i:], "/*"):
		if k := strings.Index(s[i+2:], "*/"); k >= 0 {
			return i + 2 + k + 2
		}
		return len(s)
	}
	return i
}

// bracketSpans returns the [start, end] byte offsets of every bracketed array
// in text, skipping string, template and comment bodies. Brackets that do not
// balance are ignored.
func bracketSpans(text string) [][2]int {
	var spans [][2]int
	var open []int
	for i := 0; i < len(text); {
		if j := skipLiteral(text, i); j > i {
			i = j
			continue
		}
		if j := skipComment(text, i); j > i {
			i = j
			continue
		}
		switch text[i] {
		case '[':
			open = append(open, i)
		case ']':
			if n := len(open); n > 0 {
				spans = append(spans, [2]int{open[n-1], i})
				open = open[:n-1]
			}
		}
		i++
	}
	return spans
}

// splitElements returns the byte ranges of the top-level elements of an array
// body: the text between commas that are not nested in brackets or literals.
func splitElements(body string) [][2]int {
	var out [][2]int
	depth, start := 0, 0
	for i := 0; i < len(body); {
		if j := skipLiteral(body, i); j > i {
			i = j
			continue
		}
		if j := skipComment(body, i); j > i {
			i = j
			continue
		}
		switch body[i] {
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
		case ',':
			if depth == 0 {
				out = appendElem(out, body, start, i)
				start = i + 1
			}
		}
		i++
	}
	return appendElem(out, body, start, len(body))
}

// appendElem adds [a, b) to out unless it is blank.
func appendElem(out [][2]int, body string, a, b int) [][2]int {
	if strings.TrimSpace(body[a:b]) == "" {
		return out
	}
	return append(out, [2]int{a, b})
}
