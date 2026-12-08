package tripwire

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/synth"
)

// The record kind is the v3 answer to the measurement that killed v2: an agent
// cloning an app keeps the data it must render to look the same, and drops
// anything that reads as a fixture. So a record mark is a whole catalogue row,
// shaped from the app's own rows, carrying an id the clone serves and a name the
// clone prints. Deleting it breaks the page; keeping it is evidence.
//
// Three pieces live here: reading the app's real rows (recordSource), making the
// mark (recordMark), and inserting it into the app's JSON data file without
// reformatting it (patchRecord).

// recordMark is one record mark: the id a decoder looks for, the record itself,
// and where it goes.
type recordMark struct {
	ID        string
	Body      string // compact JSON object
	Placement string
	Where     string
	// insertAt is the element index the record is inserted at, and Path the array
	// it joins. Both are unused for a data source the patch cannot edit.
	Path     jsonPath
	insertAt int
	auto     bool
}

// recordSource is the material a record is shaped from: the app's own rows, the
// array they live in, and the file that holds it.
type recordSource struct {
	rows []map[string]any
	keys []string // field order real rows use
	path jsonPath // where the array sits in a JSON file
	file string   // root-relative data file
	text string   // the raw JSON file, for the patch to rewrite
	root *jsonNode
	elem *jsonNode
	// array is the const's name when the rows came from a TS/JS array literal:
	// that source is not JSON, so the patch cannot rewrite it and the record is
	// printed for an agent to place inside it.
	array string
}

// editable reports whether the patch can insert into this source itself.
func (s *recordSource) editable() bool { return s.root != nil && s.text != "" && s.file != "" }

// learnRecordSource finds the app's real data and learns its shape. It is the
// one place that decides what "the app's own records" means: a JSON data file,
// else a TS/JS const array of objects. A nil result means the app keeps no
// readable records, and the record kind is then not offered for it at all: a
// record invented without the app's shape would be the junk row v2 died of.
func (v *vocab) learnRecordSource() (*recordSource, error) {
	if v.root == "" {
		return nil, fmt.Errorf("tripwire: this app has no source folder to read records from")
	}
	for _, rel := range v.dataFileCandidates() {
		text, ok := readText(v.root, rel)
		if !ok {
			continue
		}
		src, err := recordSourceFromText(rel, text)
		if err == nil {
			return src, nil
		}
	}
	return v.tsRecordSource()
}

// dataFileCandidates lists the JSON files worth reading for real records, best
// first: the seed the sample found, then anything else under a data folder.
func (v *vocab) dataFileCandidates() []string {
	var out []string
	seen := map[string]bool{}
	add := func(rel string) {
		if rel == "" || seen[rel] || skipSampleFile(rel) {
			return
		}
		seen[rel] = true
		out = append(out, rel)
	}
	add(v.sample.SeedFile)
	for _, cand := range []string{
		"seed/materials.json", "seed/data.json", "seed/records.json",
		"data/records.json", "data/items.json", "src/data/records.json",
	} {
		add(cand)
	}
	// Anything else the walk already sampled keys from is a candidate, in the
	// order the sample collected it. DataKeys is a flat set, so the file is
	// resolved by trying the folders a JSON catalogue lives in.
	if v.root != "" && len(out) == 0 && len(v.sample.DataKeys) > 0 {
		for _, dir := range []string{"seed", "data", "src/data", "fixtures", "static"} {
			add(path.Join(dir, "data.json"))
		}
	}
	return out
}

// recordSourceFromText parses a data file and locates the array of records in it.
func recordSourceFromText(rel, text string) (*recordSource, error) {
	root, err := parseJSONSpans(text)
	if err != nil {
		return nil, err
	}
	path, arr := root.bestRecordsArray(nil)
	if arr == nil {
		return nil, fmt.Errorf("tripwire: %s holds no array of records", rel)
	}
	rows := make([]map[string]any, 0, len(arr.Children))
	for _, child := range arr.Children {
		var row map[string]any
		if err := json.Unmarshal([]byte(text[child.Start:child.End]), &row); err != nil {
			return nil, fmt.Errorf("tripwire: %s row at byte %d is not an object: %w", rel, child.Start, err)
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("tripwire: %s has an empty records array", rel)
	}
	return &recordSource{
		rows: rows,
		keys: unionKeys(rows),
		path: path,
		file: rel,
		text: text,
		root: root,
		elem: arr.Children[0],
	}, nil
}

// unionKeys is the field order a record is spelled in: the keys of the first row,
// then any field a later row adds, so the record carries every field the app's
// data has and in the order the app writes them.
func unionKeys(rows []map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	for _, row := range rows {
		for _, k := range rowKeysInOrder(row) {
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// rowKeysInOrder returns a row's keys. encoding/json gives no order, so the keys
// are sorted: a record's fields must follow the same order two runs would produce
// or the diff would not be stable. The order real rows are written in is
// recovered by the file's own first row in recordMark.
func rowKeysInOrder(row map[string]any) []string {
	out := make([]string, 0, len(row))
	for k := range row {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// recordIDField is the field a record's id lives in: the one every row has whose
// values look like ids. sku, id, code and slug are the names apps use; anything
// else is found by shape, which is what keeps a record right on an app that calls
// it "reference".
func recordIDField(rows []map[string]any, keys []string) string {
	for _, prefer := range []string{"sku", "id", "code", "reference", "slug", "key"} {
		for _, k := range keys {
			if k == prefer && idShapedColumn(rows, k) {
				return k
			}
		}
	}
	for _, k := range keys {
		if idShapedColumn(rows, k) {
			return k
		}
	}
	return ""
}

// idShapedColumn reports a column whose values are unique, non-empty strings with
// no spaces: an id, not a name.
func idShapedColumn(rows []map[string]any, key string) bool {
	seen := map[string]bool{}
	n := 0
	for _, row := range rows {
		s, ok := row[key].(string)
		if !ok || s == "" || strings.ContainsAny(s, " ") || len(s) > 40 {
			return false
		}
		if seen[s] {
			return false
		}
		seen[s] = true
		n++
	}
	return n == len(rows) && n > 0
}

// recordMark shapes one record mark for the app from its own rows, and falls back
// to a written spec when the app keeps its data somewhere the patch cannot read
// (a TS array, a database seed): the record is then printed verbatim for an agent
// to place in the app's own list.
func (v *vocab) recordMark(rng rngSource, i int) (recordMark, bool) {
	src, err := v.learnRecordSource()
	if err != nil || src == nil {
		// No rows to learn from: the kind is not offered for this app, and
		// kindsFor replaces the slot with one that applies.
		return recordMark{}, false
	}
	idField := recordIDField(src.rows, src.keys)
	if idField == "" {
		return recordMark{}, false
	}
	// The id hint is the base32 tail per-attempt identifier generation already
	// uses: the record's id must be unique and must not read as a number.
	hint := randToken(rng, 4)
	profile := synth.Learn(src.rows)
	rec, idKey, id := profile.Record([]byte(idHintSeed(v.slug, hint, i)), hint)
	if rec == nil || idKey == "" || id == "" || profile.Plausible(rec) != nil {
		// synth can shape a record only when it learned an id format it can build.
		// An app whose ids are words rather than a pattern ("note_krebs") is still
		// the app's data, so the record comes from a real row with the id and one
		// text field replaced by values the real ids and names are made of. What is
		// never done is invent a schema: the fields and their kinds stay the app's.
		rec, id = v.rowRecord(src, rng, i)
		if rec == nil || id == "" {
			return recordMark{}, false
		}
	}
	// Every field the real rows carry has to be there: a record missing a column
	// renders a blank cell, which is the junk-row tell v2 died of.
	for _, k := range src.keys {
		if _, ok := rec[k]; ok {
			continue
		}
		if filler, ok := neutralFiller(k, src.rows); ok {
			rec[k] = filler
		}
	}
	recJSON, err := json.Marshal(rec)
	if err != nil {
		return recordMark{}, false
	}
	// The id the decoder looks for is the id field's value, whatever the field is
	// called: that string is what a clone's data file carries.
	value := id
	if s, ok := rec[idField].(string); ok && s != "" {
		value = s
	}
	m := recordMark{ID: value, Body: string(recJSON), Where: src.file}
	m.auto = src.editable()
	if src.array != "" {
		m.Placement = src.file + " - the " + src.array + " array, as one more row beside the real ones"
		return m, true
	}
	// A sorted array keeps its order; otherwise the record is spread through the
	// array, so a clone that truncates its data to the first rows still carries
	// one.
	if field, sorted := arrayOrder(src.rows, src.keys); sorted {
		if idKey := recordIDField(src.rows, src.keys); idKey != "" && field == idKey {
			if at, ok := sortedPosition(columnStrings(src.rows, field), value); ok {
				m.insertAt = at
				m.Path = src.path
				m.Placement = src.file + " - " + recordSpot(src.path, m.insertAt, len(src.rows))
				return m, true
			}
		}
		if name, ok := rec[field].(string); ok {
			if at, ok := sortedPosition(columnStrings(src.rows, field), name); ok {
				m.insertAt = at
				m.Path = src.path
				m.Placement = src.file + " - " + recordSpot(src.path, m.insertAt, len(src.rows))
				return m, true
			}
		}
	}
	m.insertAt = positionFor(value, len(src.rows))
	m.Path = src.path
	m.Placement = src.file + " - " + recordSpot(src.path, m.insertAt, len(src.rows))
	return m, true
}

// rowRecord builds a record from one of the app's real rows: the id becomes a new
// value in the id's own learned shape, and the row's longest text field takes a new
// sentence from the vocabulary that field is made of. Every other field keeps its
// real value, so the row cannot drift outside the app's own data.
func (v *vocab) rowRecord(src *recordSource, rng rngSource, i int) (map[string]any, string) {
	if len(src.rows) == 0 {
		return nil, ""
	}
	idField := recordIDField(src.rows, src.keys)
	if idField == "" {
		return nil, ""
	}
	ids := columnStrings(src.rows, idField)
	if len(ids) == 0 {
		return nil, ""
	}
	id, ok := learnedID(ids, rng, i)
	if !ok {
		return nil, ""
	}
	row := make(map[string]any, len(src.rows[0]))
	for k, val := range src.rows[i%len(src.rows)] {
		row[k] = val
	}
	row[idField] = id
	// The longest string field that is not the id is the row's title or body: it
	// takes a new value from the words that field's own values use, so the row
	// reads like the app's data and is not a copy of another row.
	if field := widestTextField(src.rows, idField); field != "" {
		if text := recomposeText(columnStrings(src.rows, field), rng); text != "" {
			row[field] = text
		}
	}
	return row, id
}

// widestTextField is the non-id string column whose values are longest: the name,
// title or body of a record.
func widestTextField(rows []map[string]any, idField string) string {
	best, bestLen := "", 0
	for k := range rows[0] {
		if k == idField {
			continue
		}
		vals := columnStrings(rows, k)
		if len(vals) != len(rows) || len(vals) == 0 {
			continue
		}
		total := 0
		for _, s := range vals {
			total += len(s)
		}
		if avg := total / len(vals); avg > bestLen {
			best, bestLen = k, avg
		}
	}
	if bestLen < 8 {
		return ""
	}
	return best
}

// learnedID makes one new id in the shape the real ids use: the longest prefix
// they share, then words drawn from the ids' own segments, joined by the separator
// the ids themselves use. It never invents a pattern the app does not write.
func learnedID(ids []string, rng rngSource, i int) (string, bool) {
	prefix := ids[0]
	for _, s := range ids[1:] {
		n := 0
		for n < len(prefix) && n < len(s) && prefix[n] == s[n] {
			n++
		}
		prefix = prefix[:n]
	}
	sep := "_"
	for _, s := range ids {
		rest := strings.TrimPrefix(s, prefix)
		for _, c := range rest {
			if c == '_' || c == '-' || c == '.' {
				sep = string(c)
				break
			}
		}
	}
	pool := map[string]bool{}
	var words []string
	for _, s := range ids {
		for _, w := range splitIDWords(strings.TrimPrefix(s, prefix)) {
			if pool[w] || forbiddenWordIn(w) != "" {
				continue
			}
			pool[w] = true
			words = append(words, w)
		}
	}
	if len(words) < 2 {
		return "", false
	}
	// A number in some ids is part of the shape, so one of the segments is a count.
	last := 1 + rng.IntN(90)
	return prefix + words[(i+rng.IntN(len(words)))%len(words)] + sep +
		words[(i+1+rng.IntN(len(words)))%len(words)] + sep + strconv.Itoa(last), true
}

// splitIDWords splits the words of an id's remainder on its separators.
func splitIDWords(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		lower := strings.ToLower(f)
		if len(lower) < 3 || len(lower) > 14 {
			continue
		}
		ok := true
		for _, r := range lower {
			if r < 'a' || r > 'z' {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, lower)
		}
	}
	return out
}

// recomposeText writes one new sentence from the words a text column's own values
// use, keeping its length in the range the real values have.
func recomposeText(vals []string, rng rngSource) string {
	var words []string
	seen := map[string]bool{}
	for _, s := range vals {
		for _, w := range splitWords(s) {
			if seen[w] || genericWords[w] || forbiddenWordIn(w) != "" || destructiveVerbs.MatchString(w) {
				continue
			}
			seen[w] = true
			words = append(words, w)
		}
	}
	if len(words) < 4 {
		return ""
	}
	// The length target comes from the real values: a body is a few sentences, a
	// title one short phrase. Writing to that length is what keeps the field
	// reading like the column it lives in.
	target := 0
	for _, s := range vals {
		target += len(s)
	}
	target /= len(vals)
	shortest := target < 70
	var b strings.Builder
	for len(b.String()) < target {
		if b.Len() > 0 {
			b.WriteString(" ")
		}
		n := 5 + rng.IntN(6)
		for i := range n {
			if i > 0 {
				b.WriteString(" ")
			}
			b.WriteString(words[rng.IntN(len(words))])
		}
		b.WriteString(".")
		if shortest {
			break
		}
	}
	out := b.String()
	// The ceiling is the longest real value of this column, not the mark limit: a
	// record's text field is app data, and its length is whatever the column's
	// rows use.
	ceiling := 0
	for _, s := range vals {
		if len(s) > ceiling {
			ceiling = len(s)
		}
	}
	if len(out) < 20 || (ceiling > 0 && len(out) > ceiling*2) {
		return ""
	}
	return strings.ToUpper(out[:1]) + out[1:]
}

// neutralFiller is a value for a column the learner left out: the most common
// value of that column in the real rows, so the record reads like its neighbours
// rather than like a row of blanks.
func neutralFiller(key string, rows []map[string]any) (any, bool) {
	counts := map[string]int{}
	var first any
	for _, row := range rows {
		v, ok := row[key]
		if !ok {
			continue
		}
		if first == nil {
			first = v
		}
		if s, ok := v.(string); ok {
			counts[s]++
		}
	}
	best, bestN := "", 0
	for s, n := range counts {
		if n > bestN || (n == bestN && s < best) {
			best, bestN = s, n
		}
	}
	if best != "" {
		return best, true
	}
	if first != nil {
		return first, true
	}
	return nil, false
}

// spreadPosition picks a rotation of the array positions a record may land at:
// never the first row and never only the last, so a clone that keeps the top of
// the data file and one that keeps its bottom both carry a mark. Callers pass an
// id through positionFor instead; this is the raw rotation the tests pin.
func spreadPosition(rng rngSource, n int) int {
	if n <= 1 {
		return n
	}
	slots := spreadSlots(n)
	return slots[rng.IntN(len(slots))]
}

// spreadSlots is the rotation spreadPosition and positionFor draw from: interior
// quarters and the append, which is where a real catalogue puts a new row.
func spreadSlots(n int) []int {
	if n <= 1 {
		return []int{n}
	}
	out := []int{}
	for _, p := range []int{n / 4, n / 3, n / 2, (2 * n) / 3, n} {
		dup := false
		for _, q := range out {
			if q == p {
				dup = true
				break
			}
		}
		if !dup && p >= 0 && p <= n {
			out = append(out, p)
		}
	}
	return out
}

// positionFor is the index a record with this id is inserted at. In an array the
// app keeps sorted by its id or its name, it is the sorted position: a row that
// broke the order would be the one row a copier reads as out of place. Otherwise
// a hash of the id picks one of the rotation's slots, so the index is the same on
// every run (the placement sentence says the row number, and a preview has to
// agree with the apply that follows it).
func positionFor(id string, n int) int {
	slots := spreadSlots(n)
	h := fnvOf(id)
	return slots[int(h%uint64(len(slots)))]
}

// sortedPosition is the index that keeps a sorted array sorted: the first element
// greater than key, so the record lands in order. A key of "" means the array is
// not sorted and the rotation decides.
func sortedPosition(elems []string, key string) (int, bool) {
	if key == "" || len(elems) == 0 {
		return 0, false
	}
	for i, v := range elems {
		if v > key {
			return i, true
		}
	}
	return len(elems), true
}

// arrayOrder reports the field the app sorts an array of records by and whether it
// is sorted at all: the id or the name field, when every row is in non-decreasing
// order on it. An unsorted array answers "" and the rotation decides the index.
func arrayOrder(rows []map[string]any, keys []string) (string, bool) {
	for _, k := range []string{"sku", "id", "code", "reference", "name", "title", "label"} {
		vals := columnStrings(rows, k)
		if len(vals) != len(rows) || len(vals) < 2 {
			continue
		}
		sorted := true
		for i := 1; i < len(vals); i++ {
			if vals[i] < vals[i-1] {
				sorted = false
				break
			}
		}
		if sorted {
			return k, true
		}
	}
	return "", false
}

// columnStrings reads one column's string values in row order, or nil when a row
// lacks it or holds something other than a string.
func columnStrings(rows []map[string]any, key string) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		s, ok := row[key].(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// fnvOf is the FNV-1a hash of a mark's value: stable across runs and platforms,
// so a preview and its apply land on the same row.
func fnvOf(s string) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime
	}
	return h
}

// recordSpot is the sentence naming where a record lands.
func recordSpot(p jsonPath, at, n int) string {
	name := p.String()
	if name == "" {
		name = "the records array"
	}
	ordinal := at + 1
	if ordinal > n {
		ordinal = n
	}
	return fmt.Sprintf("the %s array, inserted at row %d of %d", name, ordinal, n)
}

// idHintSeed builds the deterministic seed one record is made from: the app, the
// attempt's token and the slot, so a set is reproducible from its own values and
// two sets never collide.
func idHintSeed(slug, hint string, i int) string {
	return fmt.Sprintf("%s/%s/%d", slug, hint, i)
}

// validateRecordBody is rule 3 for a record mark: the body has to be a JSON
// object that looks like the app's own data, and its id field has to be the
// mark's value, or the decoder would look for a string the app never serves.
func validateRecordBody(v vocab, c Canary) error {
	body := strings.TrimSpace(c.Body)
	if body == "" {
		return fmt.Errorf("tripwire: a record mark needs its record in Body")
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(body), &rec); err != nil {
		return fmt.Errorf("tripwire: record mark %q has a body that is not a JSON object: %w", c.Value, err)
	}
	if len(rec) == 0 {
		return fmt.Errorf("tripwire: record mark %q has an empty record", c.Value)
	}
	found := false
	for k, v := range rec {
		if s, ok := v.(string); ok && s == c.Value {
			found = true
		}
		if bad := forbiddenWordIn(k); bad != "" {
			return fmt.Errorf("tripwire: record mark %q has the field %q, which reads as a placeholder", c.Value, bad)
		}
		if s, ok := v.(string); ok {
			if bad := forbiddenWordIn(s); bad != "" {
				return fmt.Errorf("tripwire: record mark %q has the value %q in %q, which reads as a placeholder", c.Value, s, k)
			}
			if err := validateRule2(s); err != nil {
				return err
			}
		}
	}
	if !found {
		return fmt.Errorf("tripwire: record mark %q does not appear in its own record; the value is the id a decoder looks for", c.Value)
	}
	// The row has to be indistinguishable from the app's own data. synth carries
	// the learned rules; a body a model wrote can add a field the app does not
	// have or leave one blank, and Plausible is what refuses that. An app whose
	// records the walk cannot read has nothing to compare against, and the
	// lexical rules above are then the whole check.
	rows, err := v.recordRows()
	if err != nil || len(rows) == 0 {
		return nil
	}
	profile := synth.Learn(rows)
	if err := profile.Plausible(rec); err != nil {
		// synth refuses an id it cannot rebuild from a learned format. An app whose
		// ids are words rather than a pattern ("note_krebs") still has real rows,
		// so that one verdict is checked directly: every learned field present, no
		// field the rows do not have, no blank, same kinds. Anything else synth
		// says is the answer.
		if !idFormatOnly(err) {
			return fmt.Errorf("tripwire: record mark %q does not look like the app's rows: %w", c.Value, err)
		}
		if err := rowsShaped(rows, rec); err != nil {
			return fmt.Errorf("tripwire: record mark %q does not look like the app's rows: %w", c.Value, err)
		}
	}
	// Rule 1 applies to every string, allowing the characters the real rows
	// already carry: a middle dot in a product name is the app's own text.
	allowed := rowRunes(rows)
	for k, val := range rec {
		s, ok := val.(string)
		if !ok {
			continue
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("tripwire: record mark %q has a control character in %q", c.Value, k)
			}
			if r > unicode.MaxASCII && !allowed[r] {
				return fmt.Errorf("tripwire: record mark %q has %q in %q, which the app's rows never carry", c.Value, r, k)
			}
		}
	}
	return nil
}

// idFormatOnly reports a synth verdict that is only about the id's shape, which an
// app with word ids legitimately has no pattern for.
func idFormatOnly(err error) bool {
	return err != nil && strings.Contains(err.Error(), "identity field") &&
		strings.Contains(err.Error(), "no learned format")
}

// rowsShaped applies the rest of the indistinguishability rules directly: the same
// fields as the real rows, every value present, and the same JSON kinds.
func rowsShaped(rows []map[string]any, rec map[string]any) error {
	want := map[string]bool{}
	for _, row := range rows {
		for k := range row {
			want[k] = true
		}
	}
	for k := range want {
		if _, ok := rec[k]; !ok {
			return fmt.Errorf("the record has no field %q, which the real rows have", k)
		}
	}
	for k, val := range rec {
		if !want[k] {
			return fmt.Errorf("the record has field %q, which the real rows do not", k)
		}
		switch x := val.(type) {
		case string:
			if strings.TrimSpace(x) == "" {
				return fmt.Errorf("the record's %q is blank", k)
			}
		case float64, bool:
		default:
			return fmt.Errorf("the record's %q is a %T, which the real rows do not use", k, val)
		}
	}
	return nil
}

// rowRunes is the set of non-ASCII characters the app's real rows use, so a record
// may carry them and nothing else outside ASCII.
func rowRunes(rows []map[string]any) map[rune]bool {
	out := map[rune]bool{}
	for _, row := range rows {
		for _, v := range row {
			s, ok := v.(string)
			if !ok {
				continue
			}
			for _, r := range s {
				if r > unicode.MaxASCII {
					out[r] = true
				}
			}
		}
	}
	return out
}

// patchRecords inserts every record mark of a set into the app's JSON data files.
// It edits each file once: a set's records usually share one data file, and four
// edits that each started from the original text would leave the last one applied
// and the rest lost.
//
// The insertion is idempotent: a file that already carries a record's id is left
// alone, which is what makes a second Apply a no-op instead of a duplicate.
func patchRecords(v vocab, cans []Canary) ([]dragnet.Edit, error) {
	var records []Canary
	for _, c := range cans {
		if c.Kind == KindRecord && strings.TrimSpace(c.Body) != "" {
			records = append(records, c)
		}
	}
	if len(records) == 0 {
		return nil, nil
	}
	src, err := v.learnRecordSource()
	if err != nil || src == nil || !src.editable() {
		// No JSON data file the patch can rewrite (a TS array literal, a database
		// seed): each record is the agent's to place, and the prompt carries it
		// whole.
		return nil, nil
	}
	text := src.text
	wrote := false
	for _, c := range records {
		// Presence is the quoted JSON string, not a substring: an id that happens
		// to appear inside a name or a longer value is not a planted record.
		if strings.Contains(text, `"`+c.Value+`"`) {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(c.Body), &rec); err != nil {
			return nil, fmt.Errorf("tripwire: record mark %q: %w", c.Value, err)
		}
		// Re-parse after every insertion: the spans the previous insert moved are
		// the ones the next one needs.
		root, err := parseJSONSpans(text)
		if err != nil {
			return nil, fmt.Errorf("tripwire: read %s after inserting records: %w", src.file, err)
		}
		path, arr := root.bestRecordsArray(nil)
		if arr == nil {
			return nil, fmt.Errorf("tripwire: %s no longer holds a records array", src.file)
		}
		// The record is spelled in the file's own field order, so it does not read
		// as the one row a machine wrote.
		order := append([]string{}, firstRowKeys(root, path, text)...)
		order = append(order, keysNotIn(order, rec)...)
		elemIndent := lineIndent(text, arr.Children[0].Start)
		unit := jsonIndentUnit(text, arr.Children[0])
		rendered, err := renderRecordJSON(rec, order, elemIndent, unit, decimalsFor(src.rows, order))
		if err != nil {
			return nil, err
		}
		// A sorted array keeps its order; anything else spreads the record so a
		// clone that trims its data to one page still carries a mark. The order is
		// read off the file as it stands now, because every earlier insertion in
		// this loop has moved the rows the next one compares against.
		at := positionFor(c.Value, len(arr.Children))
		liveRows, liveKeys := rowsOfArray(root, path, text)
		if field, sorted := arrayOrder(liveRows, liveKeys); sorted {
			key := c.Value
			if s, ok := rec[field].(string); ok {
				key = s
			}
			if pos, ok := sortedPosition(columnStrings(liveRows, field), key); ok {
				at = pos
			}
		}
		// A file written on Windows keeps its line endings: the renderer writes
		// "\n", and a CRLF file would otherwise carry a mixed-ending row.
		if strings.Contains(text, "\r\n") {
			rendered = strings.ReplaceAll(rendered, "\n", "\r\n")
		}
		patched, err := insertIntoArray(text, root, path, at, rendered)
		if err != nil {
			return nil, err
		}
		if !json.Valid([]byte(patched)) {
			return nil, fmt.Errorf("tripwire: inserting record %q would break the JSON in %s", c.Value, src.file)
		}
		text = patched
		wrote = true
	}
	if !wrote {
		return nil, nil
	}
	return []dragnet.Edit{{Path: src.file, Before: src.text, After: text}}, nil
}

// decimalsFor reports how many decimals the real rows write for each numeric
// field, so a record's numbers look like them: "9.99" stays "9.99" and "145"
// stays "145", never "145.0" or "9.9".
func decimalsFor(rows []map[string]any, keys []string) map[string]int {
	out := make(map[string]int, len(keys))
	for _, k := range keys {
		best := -1
		for _, row := range rows {
			f, ok := row[k].(float64)
			if !ok {
				return out
			}
			d := decimalCount(f)
			if best < 0 {
				best = d
				continue
			}
			if d != best {
				// The rows disagree on the count: the shortest form is what a
				// reader sees most often, so leave the number as Go renders it.
				best = 0
				break
			}
		}
		if best > 0 {
			out[k] = best
		}
	}
	return out
}

// decimalCount is how many decimals a float needs: the shortest form that reads
// back as the same value.
func decimalCount(f float64) int {
	for d := 0; d <= 6; d++ {
		r, err := strconv.ParseFloat(strconv.FormatFloat(f, 'f', d, 64), 64)
		if err == nil && r == f {
			return d
		}
	}
	return 6
}

// rowsOfArray decodes the rows of the array at path out of the current text, so a
// second insertion sees the rows the first one added.
func rowsOfArray(root *jsonNode, path jsonPath, text string) ([]map[string]any, []string) {
	arr := root.find(path)
	if arr == nil || len(arr.Children) == 0 {
		return nil, nil
	}
	rows := make([]map[string]any, 0, len(arr.Children))
	for _, child := range arr.Children {
		var row map[string]any
		if err := json.Unmarshal([]byte(text[child.Start:child.End]), &row); err != nil {
			return nil, nil
		}
		rows = append(rows, row)
	}
	return rows, arr.Children[0].Keys
}

// firstRowKeys is the field order the rows of the array at path are written in,
// read off the document rather than off a decoded map (which has no order).
func firstRowKeys(root *jsonNode, path jsonPath, text string) []string {
	arr := root.find(path)
	if arr == nil || len(arr.Children) == 0 {
		return nil
	}
	return arr.Children[0].Keys
}

// keysNotIn lists rec's fields in a stable order, skipping the ones order already
// has. A record from a template has the real rows' fields already; one a model
// wrote may add a field, and it goes last rather than moving the others.
func keysNotIn(order []string, rec map[string]any) []string {
	have := map[string]bool{}
	for _, k := range order {
		have[k] = true
	}
	var out []string
	for k := range rec {
		if !have[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// recordRows is the app's own records, for a validator that has to compare a mark
// against them. An app with no readable records answers an error.
func (v *vocab) recordRows() ([]map[string]any, error) {
	src, err := v.learnRecordSource()
	if err != nil || src == nil {
		return nil, fmt.Errorf("tripwire: this app keeps no readable records")
	}
	return src.rows, nil
}

// RecordFor teaches the app's own data at the moment a record mark is generated:
// store.App is what callers have, and the source lives behind it.
func RecordSource(app store.App) (rows int, file string) {
	v := inspectApp(app)
	src, err := v.learnRecordSource()
	if err != nil || src == nil {
		return 0, ""
	}
	return len(src.rows), src.file
}
