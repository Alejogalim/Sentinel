package synth

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
	"unicode"
)

// Kind is the shape of one field: what a record of this profile puts there.
type Kind int

const (
	// KindString is a string: a name, a brand, a unit, a place.
	KindString Kind = iota
	// KindInt is a whole number inside the field's learned range.
	KindInt
	// KindFloat is a decimal number inside the field's learned range, written with the
	// decimals the real values use.
	KindFloat
	// KindBool is true or false, in the real values' proportion.
	KindBool
	// KindID is a string in a learned id format: a lead ("AD-"), digits, a trail ("-L").
	KindID
	// KindList is an array; elements come from the field's learned element shape.
	KindList
	// KindObject is a nested object with a learned set of keys.
	KindObject
	// KindNull is a field that is null in every real row.
	KindNull
)

// String names the kind, for error messages.
func (k Kind) String() string {
	switch k {
	case KindString:
		return "string"
	case KindInt:
		return "int"
	case KindFloat:
		return "float"
	case KindBool:
		return "bool"
	case KindID:
		return "id"
	case KindList:
		return "list"
	case KindObject:
		return "object"
	case KindNull:
		return "null"
	}
	return "unknown"
}

// Style is everything one field's values are made of: their numeric range, the format of an
// id, and the word pools a name is built from. A profile keeps one style for the field as a
// whole and, where a field's values depend on another field (a name differs per category), one
// style per value of that group.
type Style struct {
	// Numbers. IntPct is the share of real values written without a fraction, so a column
	// that mostly holds whole numbers keeps mostly holding them.
	Min      float64 `json:"min"`
	Max      float64 `json:"max"`
	Decimals int     `json:"decimals"`
	IntPct   int     `json:"intPct"`
	TruePct  int     `json:"truePct"`
	// ZeroSeen records that a real value is zero, so a zero is plausible there.
	ZeroSeen bool `json:"zeroSeen"`
	// ListLens is the element count real arrays have, for a list field.
	ListLens []int `json:"listLens,omitempty"`

	// Identity format. A dash id is "<lead><digits><trail>" ("AD-10222-L"), learned from the
	// values themselves. A field whose ids share no such literal but still have a shape keeps
	// that shape here (see idfmt.go): a uuid, a hex key, a plain digit id, a slug. A Style with
	// no format at all cannot make an id, and the row is not served.
	IDShape      string    `json:"idShape,omitempty"`
	IDLens       []int     `json:"idLens,omitempty"`
	IDLenWeights []int     `json:"idLenWeights,omitempty"`
	SlugSegs     []SegPool `json:"slugSegs,omitempty"`
	Leads        []string  `json:"leads,omitempty"`
	LeadWeights  []int     `json:"leadWeights,omitempty"`
	Trails       []string  `json:"trails,omitempty"`
	TrailWeights []int     `json:"trailWeights,omitempty"`
	Digits       []int     `json:"digits,omitempty"`
	DigitWeights []int     `json:"digitWeights,omitempty"`

	// Text. Sep is the string that splits a value into segments (" · "); Segs holds one
	// word pool per segment, so a name is built as "<words> · <words>". Words is the pool
	// for a value that is not segmented.
	Sep     string    `json:"sep,omitempty"`
	Segs    []SegPool `json:"segs,omitempty"`
	Words   []string  `json:"words,omitempty"`
	Weights []int     `json:"weights,omitempty"`
	// Samples holds the real values of a small set of distinct values; Enum then means a
	// made value must be one of them (a brand, a unit, a category).
	Samples []string `json:"samples,omitempty"`
	Enum    bool     `json:"enum,omitempty"`
}

// SegPool is the vocabulary of one segment of a value. Real segments come in a few shapes - a
// run of words ("Contract Sealant"), a size ("24 in", "30 x 60"), a grade ("50lb") - so the
// pool keeps one Template per shape: the token count the shape has and the vocabulary of each
// token position. A made segment is then another size or another product name, never the two
// shapes spliced together.
type SegPool struct {
	Words   []string   `json:"words"`
	Weights []int      `json:"weights"`
	Lens    []int      `json:"lens"`
	Temps   []Template `json:"temps,omitempty"`
}

// Template is one shape of a segment: how many tokens it has, and what each position holds.
type Template struct {
	Len   int       `json:"len"`
	Count int       `json:"count"`
	Pos   []PosPool `json:"pos"`
}

// PosPool is the vocabulary of one token position inside a segment.
type PosPool struct {
	Words   []string `json:"words"`
	Weights []int    `json:"weights"`
}

// Field is what Learn found out about one key of a record.
type Field struct {
	Key  string `json:"key"`
	Kind Kind   `json:"kind"`
	Style
	// Groups holds the style of this field for one value of the profile's group field,
	// when the values depend on it: the words real names of that category use, the id lead
	// real ids of that category carry, the numeric range real rows of it show.
	Groups map[string]Style `json:"groups,omitempty"`
	// Elem is a list field's element shape; Keys is an object field's nested fields.
	Elem *Field  `json:"elem,omitempty"`
	Keys []Field `json:"keys,omitempty"`
}

// Profile is the learned shape of a set of real records.
//
// Fields are sorted by key, since a decoded row is a map and a map keeps no order. IDKey names
// the field that carries a row's identity: the field a decoy row's mark goes in.
// GroupKey names the field whose value conditions the others ("category"), and GroupValues the
// values it takes, so a made record picks a category and then the words, id lead and numeric
// ranges real rows of that category show.
type Profile struct {
	Fields       []Field  `json:"fields"`
	IDKeyName    string   `json:"idKey"`
	GroupKey     string   `json:"groupKey,omitempty"`
	GroupValues  []string `json:"groupValues,omitempty"`
	GroupWeights []int    `json:"groupWeights,omitempty"`
	// Used holds the identity values real rows use, never a whole record.
	Used map[string]bool `json:"used,omitempty"`

	index  map[string]int
	usedId map[string]bool
}

const (
	// maxSamples bounds the real values a field keeps for reference.
	maxSamples = 64
	// maxWords bounds a pool, so a profile stays small enough to carry around.
	maxWords = 48
	// maxEnum is the largest set of distinct values treated as an enumeration.
	maxEnum = 64
	// maxTrails bounds the leads and trails kept: beyond that a field's format is not a
	// format, it is a free string.
	maxTrails = 64
	// minGroupRows is how many real rows a group needs before its own pools are used.
	minGroupRows = 3
)

// Learn derives a Profile from real records. Rows of different shapes are all learned: the
// union of their keys becomes the profile, and a key a row lacks is learned from the rows that
// have it. Learn returns an empty profile for no rows.
func Learn(rows []map[string]any) Profile {
	var p Profile
	if len(rows) == 0 {
		return p
	}
	keys := keyOrder(rows)
	p.Fields = make([]Field, 0, len(keys))
	for _, k := range keys {
		var vals []any
		missing := 0
		for _, row := range rows {
			v, ok := row[k]
			if !ok {
				missing++
				continue
			}
			vals = append(vals, v)
		}
		p.Fields = append(p.Fields, learnField(k, vals, missing == len(rows)))
	}
	p.finish()
	p.IDKeyName = pickIDKey(p.Fields)
	p.learnGroups(rows)
	p.observeUsed(rows)
	return p
}

// keyOrder returns every key of the rows, sorted. A decoded row is a map, and a map has no key
// order to learn: the caller that has the real bytes reorders a served row's keys through its
// own watermark, and a clone that copies the values cannot tell what order the server used.
func keyOrder(rows []map[string]any) []string {
	seen := map[string]bool{}
	keys := make([]string, 0, 16)
	for _, row := range rows {
		for k := range row {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

// orderedKeys returns a map's keys sorted, so anything derived from a map is deterministic even
// though Go randomizes iteration.
func orderedKeys(row map[string]any) []string {
	keys := make([]string, 0, len(row))
	for k := range row {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// learnField derives one field's shape from its real values.
func learnField(key string, vals []any, alwaysMissing bool) Field {
	f := Field{Key: key, Style: Style{Decimals: -1}}
	if alwaysMissing {
		f.Kind = KindNull
		return f
	}
	counts := map[Kind]int{}
	for _, v := range vals {
		counts[kindOfValue(v)]++
	}
	f.Kind = dominantKind(counts)
	learnStyle(key, &f.Style, vals, f.Kind)
	if f.Kind == KindString && f.hasIDFormat() {
		// The values share an id format, so the field is an identity, not free text: a made
		// value must stay inside that format.
		f.Kind = KindID
		f.Enum = false
	}

	switch f.Kind {
	case KindList:
		var elems []any
		lens := map[int]int{}
		for _, v := range vals {
			list, _ := v.([]any)
			lens[len(list)]++
			elems = append(elems, list...)
		}
		f.ListLens, _ = intKeys(lens)
		elem := learnField(key+"[]", elems, len(elems) == 0)
		if len(elems) == 0 {
			elem.Kind = KindNull
		}
		f.Elem = &elem
	case KindObject:
		sub := make([]map[string]any, 0, len(vals))
		for _, v := range vals {
			if obj, ok := v.(map[string]any); ok {
				sub = append(sub, obj)
			}
		}
		f.Keys = Learn(sub).Fields
	}
	return f
}

// hasIDFormat reports whether the field carries an identity format a made value can follow.
func (f Field) hasIDFormat() bool {
	return f.IDShape != "" || len(f.Leads) > 0 || len(f.Digits) > 0
}

// learnStyle fills one style from real values of the given kind.
func learnStyle(key string, s *Style, vals []any, kind Kind) {
	switch kind {
	case KindInt, KindFloat:
		learnNumbers(s, vals, kind)
	case KindBool:
		yes, total := 0, 0
		for _, v := range vals {
			if b, ok := v.(bool); ok {
				total++
				if b {
					yes++
				}
			}
		}
		if total > 0 {
			s.TruePct = yes * 100 / total
		}
	case KindString, KindID:
		learnText(s, vals)
	}
	// A numeric column can be an id too: a digit id is a number on the wire. Only a key that names
	// an identity is read that way, so a stock count or a price is never mistaken for one.
	if s.IDShape == "" && kind != KindString && kind != KindID && idLikeKeyName(key) {
		learnShapeFormat(s, vals)
	}
}

// idLikeKeyName reports whether a field name is one an app gives its identity: "id", "uuid",
// "sku", and any "<thing>_id" or "<thing>_code".
func idLikeKeyName(key string) bool {
	l := strings.ToLower(key)
	switch l {
	case "id", "uuid", "guid", "sku", "code", "slug", "ref", "reference", "number", "key":
		return true
	}
	for _, suffix := range []string{"_id", "_uuid", "_guid", "_sku", "_code", "_slug", "_ref", "_number", "_key"} {
		if strings.HasSuffix(l, suffix) {
			return true
		}
	}
	return false
}

// learnShapeFormat fills the style's identity shape when the values have one but no literal
// format. A column whose values have neither is left with no format, and makeID then declines:
// an id the format does not explain is the tell that gets a row dropped.
func learnShapeFormat(s *Style, vals []any) {
	strs := identityStrings(vals)
	if len(strs) == 0 {
		return
	}
	shape, lens, weights := learnIDShape(strs)
	if shape == "" {
		return
	}
	s.IDShape, s.IDLens, s.IDLenWeights = shape, lens, weights
	if shape == idSlug {
		parts := 2
		if len(lens) > 0 {
			parts = lens[len(lens)-1]
		}
		s.SlugSegs = slugSegs(strs, parts)
	}
}

// learnNumbers fills a numeric range and the decimal count of a field.
func learnNumbers(s *Style, vals []any, kind Kind) {
	first := true
	ints, total := 0, 0
	decimals := map[int]int{}
	for _, v := range vals {
		n, ok := numericValue(v)
		if !ok {
			continue
		}
		total++
		if n == 0 {
			s.ZeroSeen = true
		}
		if n == math.Trunc(n) {
			ints++
		}
		if first || n < s.Min {
			s.Min = n
		}
		if first || n > s.Max {
			s.Max = n
		}
		first = false
		decimals[decimalCount(v)]++
	}
	if kind == KindInt {
		s.Min, s.Max = math.Trunc(s.Min), math.Trunc(s.Max)
		s.Decimals = 0
	} else {
		s.Decimals = 0
		best := -1
		for d, n := range decimals {
			if n > best || (n == best && d > s.Decimals) {
				s.Decimals, best = d, n
			}
		}
		if s.Decimals < 0 {
			s.Decimals = 2
		}
	}
	if total > 0 {
		s.IntPct = ints * 100 / total
	}
}

// decimalCount reads how many digits the written form of a number has after the point.
func decimalCount(v any) int {
	n, ok := v.(json.Number)
	if !ok {
		if _, isFloat := v.(float64); isFloat {
			return 2
		}
		return 0
	}
	s := n.String()
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return 0
	}
	return len(s) - dot - 1
}

// learnText fills a string field's vocabulary and, when the values share one, their id format.
func learnText(s *Style, vals []any) {
	strs := make([]string, 0, len(vals))
	distinct := map[string]int{}
	for _, v := range vals {
		str, ok := v.(string)
		if !ok || str == "" {
			continue
		}
		strs = append(strs, str)
		distinct[str]++
	}
	if len(strs) == 0 {
		return
	}
	s.Samples, _ = topWeighted(distinct, maxSamples)
	// A small set of repeating values is an enumeration (a brand, a unit, a category). A column
	// where every value is distinct is free text: a made value must be new, not one of the real
	// ones.
	s.Enum = len(distinct) <= maxEnum && len(distinct) < len(strs)
	if learnIDFormat(s, strs) {
		return
	}
	// No literal format, but the values may still have a shape (a uuid, a hex key, digits, a
	// slug). That shape is what a made id follows, so an id column never falls back to a
	// generated-looking key.
	if shape, lens, weights := learnIDShape(strs); shape != "" {
		s.IDShape, s.IDLens, s.IDLenWeights = shape, lens, weights
		if shape == idSlug {
			parts := 2
			if len(lens) > 0 {
				parts = lens[len(lens)-1]
			}
			s.SlugSegs = slugSegs(strs, parts)
		}
		return
	}
	// Not an id: learn the words the values are made of, per segment where the values split
	// and as a whole where they do not. A value of one word ("each") and a value of a run of
	// words ("Contract Sealant") are both a pool of one segment.
	sep, parts := sharedSeparator(strs)
	if sep == "" || parts < 2 {
		sep, parts = "", 1
	}
	s.Sep = sep
	// The whole value's vocabulary, alongside the per-segment pools: a field whose values do not
	// split still has one pool, and a caller reading Words gets the same words Segs would.
	all := map[string]int{}
	for _, str := range strs {
		for _, t := range valueWords(str) {
			all[t]++
		}
	}
	s.Words, s.Weights = topWeighted(all, maxWords)
	s.Segs = make([]SegPool, parts)
	for i := range s.Segs {
		counts := map[string]int{}
		lens := map[int]int{}
		toksByLen := map[int][][]string{}
		for _, str := range strs {
			seg := str
			if sep != "" {
				got := strings.Split(str, sep)
				if len(got) != parts {
					continue
				}
				seg = got[i]
			}
			toks := valueWords(seg)
			lens[len(toks)]++
			toksByLen[len(toks)] = append(toksByLen[len(toks)], toks)
			for _, t := range toks {
				counts[t]++
			}
		}
		s.Segs[i].Words, s.Segs[i].Weights = topWeighted(counts, maxWords)
		s.Segs[i].Lens, _ = intKeys(lens)
		s.Segs[i].Temps = templates(toksByLen)
	}
}

// sharedSeparator returns the separator that splits at least 90% of the values into the same
// number of parts, and that number.
func sharedSeparator(strs []string) (string, int) {
	for _, sep := range []string{" · ", " — ", " | ", " - ", ", "} {
		counts := map[int]int{}
		for _, s := range strs {
			counts[len(strings.Split(s, sep))]++
		}
		parts, n := 1, 0
		for p, c := range counts {
			if c > n {
				parts, n = p, c
			}
		}
		if parts > 1 && n*10 >= len(strs)*9 {
			return sep, parts
		}
	}
	return "", 1
}

// templates turns the token lists of one segment into its shapes: one template per token count,
// each with a pool per position. A count seen once is not a shape; it is one odd row, and its
// words are still in the segment's pool.
func templates(toksByLen map[int][][]string) []Template {
	shapes := make([]Template, 0, len(toksByLen))
	for n, lists := range toksByLen {
		if n < 2 || n > 8 || len(lists) < 2 {
			continue
		}
		t := Template{Len: n, Count: len(lists), Pos: make([]PosPool, n)}
		for j := range n {
			counts := map[string]int{}
			for _, toks := range lists {
				counts[toks[j]]++
			}
			t.Pos[j].Words, t.Pos[j].Weights = topWeighted(counts, maxWords)
		}
		shapes = append(shapes, t)
	}
	sort.Slice(shapes, func(i, j int) bool {
		if shapes[i].Count != shapes[j].Count {
			return shapes[i].Count > shapes[j].Count
		}
		return shapes[i].Len < shapes[j].Len
	})
	return shapes
}

// intKeys returns the sorted distinct keys of a count map and their counts.
func intKeys(counts map[int]int) ([]int, []int) {
	keys := make([]int, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	weights := make([]int, len(keys))
	for i, k := range keys {
		weights[i] = counts[k]
	}
	return keys, weights
}

// learnIDFormat fills a style's id format when every value shares one, and reports whether it
// did. The format is a lead, a run of digits, and a trail: "AD-10222-L" is lead "AD-", digits
// "10222", trail "-L". A field whose values share no such structure is plain text.
func learnIDFormat(s *Style, strs []string) bool {
	leads, trails, digits := map[string]int{}, map[string]int{}, map[int]int{}
	parsed := 0
	for _, str := range strs {
		lead, run, trail, ok := splitID(str)
		if !ok {
			continue
		}
		parsed++
		leads[lead]++
		trails[trail]++
		digits[len(run)]++
	}
	// Near-total coverage is what makes a format a format. A column where a third of the
	// values are shaped differently is free text that happens to contain some ids.
	if parsed*10 < len(strs)*9 {
		return false
	}
	if len(leads) > maxTrails || len(trails) > maxTrails {
		return false
	}
	s.Leads, s.LeadWeights = topWeighted(leads, maxTrails)
	s.Trails, s.TrailWeights = topWeighted(trails, maxTrails)
	s.Digits, s.DigitWeights = intKeys(digits)
	// A digit count that appears once in a thousand rows is noise; keep what recurs.
	s.Digits, s.DigitWeights = commonInts(s.Digits, s.DigitWeights, len(strs))
	return true
}

// splitID splits "<lead><digits><trail>": a non-empty lead without digits, a run of digits, and a
// short trail. It reports false for a value that has no such structure or that contains
// whitespace, which is what keeps a name ("Contract Sealant Tube · 48 in", "Board 30") from being
// read as an id.
func splitID(s string) (lead, digits, trail string, ok bool) {
	start := strings.IndexFunc(s, func(r rune) bool { return r >= '0' && r <= '9' })
	if start <= 0 {
		return "", "", "", false
	}
	end := start
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	lead, digits, trail = s[:start], s[start:end], s[end:]
	// An id has no whitespace: a value that splits into words is a name ("Board 30"), not an
	// id, even when a word is a number. A trail is short punctuation or a short suffix
	// ("-L", "-0", ".v2").
	if len(trail) > 6 || strings.ContainsAny(lead, " \t") || strings.ContainsAny(trail, " \t") {
		return "", "", "", false
	}
	if strings.IndexFunc(lead, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0 {
		return "", "", "", false
	}
	return lead, digits, trail, true
}

// commonInts keeps the values that recur: a digit count of 4 used 1783 times and 5 used 218
// times are both a format, while a count used twice in a thousand rows is an accident.
func commonInts(vals, weights []int, total int) ([]int, []int) {
	keepV := make([]int, 0, len(vals))
	keepW := make([]int, 0, len(vals))
	for i, v := range vals {
		if weights[i]*50 >= total || weights[i] >= 3 {
			keepV = append(keepV, v)
			keepW = append(keepW, weights[i])
		}
	}
	if len(keepV) == 0 {
		return vals, weights
	}
	return keepV, keepW
}

// topWeighted returns the n most common keys and their counts, ties broken by the key so the
// result never depends on map order.
func topWeighted(counts map[string]int, n int) ([]string, []int) {
	type kv struct {
		k string
		n int
	}
	all := make([]kv, 0, len(counts))
	for k, c := range counts {
		all = append(all, kv{k, c})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].n != all[j].n {
			return all[i].n > all[j].n
		}
		return all[i].k < all[j].k
	})
	if len(all) > n {
		all = all[:n]
	}
	keys := make([]string, len(all))
	weights := make([]int, len(all))
	for i, e := range all {
		keys[i], weights[i] = e.k, e.n
	}
	return keys, weights
}

// valueWords splits a value into the tokens a new value is built from: words and numbers, with
// the punctuation a real name carries ("1/2", "1-1/4", "50lb") kept as one token.
func valueWords(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	prevWord := false
	for _, r := range s {
		switch {
		case isAlnum(r):
			cur.WriteRune(r)
			prevWord = true
		case (r == '/' || r == '-' || r == '.' || r == '+') && prevWord:
			cur.WriteRune(r)
		default:
			flush()
			prevWord = false
		}
	}
	flush()
	return out
}

// isAlnum reports a letter or a digit.
func isAlnum(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// kindOfValue classifies a decoded JSON value.
func kindOfValue(v any) Kind {
	switch v.(type) {
	case nil:
		return KindNull
	case bool:
		return KindBool
	case string:
		return KindString
	case []any:
		return KindList
	case map[string]any:
		return KindObject
	}
	if f, ok := numericValue(v); ok {
		if f == math.Trunc(f) {
			return KindInt
		}
		return KindFloat
	}
	return KindNull
}

// numericValue reads a decoded JSON number as a float64.
func numericValue(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

// dominantKind returns the most common kind, preferring the earlier kind in declaration order
// so a column that is half numbers is treated as a number rather than as null.
func dominantKind(counts map[Kind]int) Kind {
	best, bestN := KindString, -1
	for _, k := range []Kind{KindString, KindInt, KindFloat, KindBool, KindID, KindList, KindObject, KindNull} {
		if n := counts[k]; n > bestN {
			best, bestN = k, n
		}
	}
	return best
}

// finish builds the profile's field index.
func (p *Profile) finish() {
	p.index = make(map[string]int, len(p.Fields))
	for i, f := range p.Fields {
		p.index[f.Key] = i
	}
}

// learnGroups fills the per-group styles, so a made record's words, id lead and numeric ranges
// match the category it names instead of the catalogue as a whole.
func (p *Profile) learnGroups(rows []map[string]any) {
	key := pickGroupKey(p.Fields, p.IDKeyName)
	if key == "" || len(rows) == 0 {
		return
	}
	buckets := map[string][]map[string]any{}
	order := make([]string, 0, 8)
	for _, row := range rows {
		v, ok := row[key].(string)
		if !ok || v == "" {
			continue
		}
		if _, seen := buckets[v]; !seen {
			order = append(order, v)
		}
		buckets[v] = append(buckets[v], row)
	}
	if len(buckets) < 2 {
		return
	}
	p.GroupKey = key
	for _, v := range order {
		if len(buckets[v]) >= minGroupRows {
			p.GroupValues = append(p.GroupValues, v)
			p.GroupWeights = append(p.GroupWeights, len(buckets[v]))
		}
	}
	if len(p.GroupValues) < 2 {
		p.GroupKey, p.GroupValues, p.GroupWeights = "", nil, nil
		return
	}
	for i := range p.Fields {
		f := &p.Fields[i]
		if f.Key == key || f.Kind == KindObject || f.Kind == KindList || f.Kind == KindNull {
			continue
		}
		groups := make(map[string]Style, len(p.GroupValues))
		for _, v := range p.GroupValues {
			var vals []any
			for _, row := range buckets[v] {
				if val, ok := row[f.Key]; ok {
					vals = append(vals, val)
				}
			}
			if len(vals) == 0 {
				continue
			}
			var st Style
			st.Decimals = -1
			learnStyle(f.Key, &st, vals, f.Kind)
			if styleHasPools(st) {
				groups[v] = st
			}
		}
		if len(groups) == len(p.GroupValues) {
			f.Groups = groups
		}
	}
}

// styleHasPools reports whether a style carries something worth using: a word pool, an id
// format, or a numeric range.
func styleHasPools(s Style) bool {
	return len(s.Words) > 0 || len(s.Segs) > 0 || len(s.Leads) > 0 || len(s.Samples) > 0 ||
		s.Min != 0 || s.Max != 0
}

// pickGroupKey names the field whose value conditions the others: a small set of categories.
// A field named like a category wins; otherwise the string field with the fewest distinct
// values in the range a category would have.
func pickGroupKey(fields []Field, idKey string) string {
	preferred := []string{"category", "type", "kind", "group", "class", "segment", "family",
		"department", "dept", "line", "collection", "genre", "section", "area"}
	for _, want := range preferred {
		for _, f := range fields {
			if f.Key == idKey || f.Kind != KindString {
				continue
			}
			if strings.ToLower(f.Key) == want {
				return f.Key
			}
		}
	}
	best, bestN := "", 65
	for _, f := range fields {
		if f.Key == idKey || f.Key == "id" || f.Kind != KindString || !f.Enum {
			continue
		}
		n := len(f.Samples)
		if n >= 2 && n < bestN {
			best, bestN = f.Key, n
		}
	}
	return best
}

// pickIDKey names the field a row's identity goes in: a SKU or id-like name first, then any
// id-format field, then a code or slug.
func pickIDKey(fields []Field) string {
	best, bestRank := "", 5
	for _, f := range fields {
		// A digit id column decodes as numbers and is still an identity: its shape is what a
		// made value follows, so it is eligible exactly like a string id.
		if f.Kind != KindID && f.Kind != KindString && !(f.Kind == KindInt && f.IDShape != "") {
			continue
		}
		l := strings.ToLower(f.Key)
		rank := 5
		switch {
		case l == "sku" || l == "sku_id" || l == "product_sku" || l == "sku_code":
			rank = 0
		case l == "id" || l == "uuid" || l == "guid" || strings.HasSuffix(l, "_id"):
			rank = 1
		case f.Kind == KindID:
			rank = 2
		case l == "code" || strings.HasSuffix(l, "_code"):
			rank = 3
		case l == "slug" || strings.HasSuffix(l, "_slug"):
			rank = 4
		}
		if rank < bestRank {
			best, bestRank = f.Key, rank
		}
	}
	return best
}

// observeUsed records the identity values the real rows use, so a made record never duplicates
// a real one. Only the identity field is stored, never a whole record.
func (p *Profile) observeUsed(rows []map[string]any) {
	p.usedId = make(map[string]bool, min(len(rows), maxSamples*4))
	p.Used = make(map[string]bool, min(len(rows), maxSamples*4))
	if p.IDKeyName == "" {
		return
	}
	for _, row := range rows {
		// The written form, whatever the column decodes as: a digit id is a number on the wire and
		// a string in the ledger.
		if s := valueString(row[p.IDKeyName]); s != "" {
			p.usedId[s] = true
			p.Used[s] = true
		}
	}
}

// MarkUsed records more identity values as used, so a made id never duplicates one the caller
// knows about beyond the rows the profile was learned from: every id of the page a decoy row is
// about to join, for instance. It is safe to call with blanks and with values already recorded.
func (p *Profile) MarkUsed(values ...string) {
	if p.usedId == nil {
		p.usedId = map[string]bool{}
	}
	if p.Used == nil {
		p.Used = map[string]bool{}
	}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		p.usedId[v] = true
		p.Used[v] = true
	}
}

// IDKey returns the name of the field that carries a record's identity, or "" when the profile
// has no id-like field.
func (p Profile) IDKey() string { return p.IDKeyName }

// Field returns the learned field with this key.
func (p Profile) Field(key string) (Field, bool) {
	if p.index != nil {
		if i, ok := p.index[key]; ok {
			return p.Fields[i], true
		}
		return Field{}, false
	}
	for _, f := range p.Fields {
		if f.Key == key {
			return f, true
		}
	}
	return Field{}, false
}
