package synth

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// canonicalDecimals is the decimal count a style's numbers are written with when the style has
// none (an integer column, a profile learned from nothing).
const canonicalDecimals = 2

// Clone returns a deep copy of the profile, so a caller can record extra used values per response
// without disturbing the profile it learned. The lookup tables are rebuilt, never shared.
func (p Profile) Clone() Profile {
	out := p
	out.Fields = make([]Field, len(p.Fields))
	for i, f := range p.Fields {
		out.Fields[i] = f.clone()
	}
	if p.Used != nil {
		out.Used = make(map[string]bool, len(p.Used))
		for k := range p.Used {
			out.Used[k] = true
		}
	}
	if p.usedId != nil {
		out.usedId = make(map[string]bool, len(p.usedId))
		for k := range p.usedId {
			out.usedId[k] = true
		}
	}
	out.finish()
	return out
}

// clone copies a field, including its nested shapes and its per-group styles.
func (f Field) clone() Field {
	out := f
	if len(f.Groups) > 0 {
		out.Groups = make(map[string]Style, len(f.Groups))
		for k, v := range f.Groups {
			out.Groups[k] = v
		}
	}
	if f.Elem != nil {
		elem := f.Elem.clone()
		out.Elem = &elem
	}
	if len(f.Keys) > 0 {
		out.Keys = make([]Field, len(f.Keys))
		for i, k := range f.Keys {
			out.Keys[i] = k.clone()
		}
	}
	return out
}

// Record makes one record that fits the profile. The same seed always yields the same record,
// and the same idHint always yields the same identity value, so the id that was served to a
// session can be recomputed later from that session and the canary it carried.
//
// idHint decides the identity value: the id is built in the real format from the seed's and the
// hint's own bits, so it stays inside the format and still names both. That is what makes a
// served row attributable - the row carries the session in the field a clone has to keep for the
// row to work, written the way the app writes its own ids.
//
// Record returns the record, the identity field's name, and its value. A profile with no fields
// returns an empty record and empty strings; a caller must not serve that.
func (p Profile) Record(seedBytes []byte, idHint string) (map[string]any, string, string) {
	if len(p.Fields) == 0 {
		return map[string]any{}, "", ""
	}
	rec := make(map[string]any, len(p.Fields))
	group := p.pickGroup(newPRNG(seed(seedBytes, []byte("group"))))
	used := p.usedSet()

	var idKey, idVal string
	for _, f := range p.Fields {
		r := newPRNG(seed(seedBytes, []byte(f.Key)))
		if f.Key == p.GroupKey && group != "" {
			// The group decides the other fields' styles, so the record names the group those
			// styles belong to.
			rec[f.Key] = group
			continue
		}
		st := p.styleOf(f, group)
		if f.Key == p.IDKeyName {
			v, ok := makeID(f.Key, st, r, idHint, used)
			if !ok {
				// The column's ids follow no format this package can reproduce, so any value it
				// invents would stand out. The row is not served: see synth's makeID.
				return map[string]any{}, "", ""
			}
			if f.Kind == KindInt {
				// The column is a number: a digit id that decodes as numbers in the real rows has
				// to be a number here too, or the row's type gives it away.
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					return map[string]any{}, "", ""
				}
				rec[f.Key] = n
			} else {
				rec[f.Key] = v
			}
			if idKey == "" {
				idKey, idVal = f.Key, v
			}
			continue
		}
		rec[f.Key] = makeValue(f, st, r, idHint)
	}
	return rec, idKey, idVal
}

// MakeID returns the identity value the profile uses for seedBytes and idHint without building
// the rest of the record. It is how a ledger's served id is recomputed from the session and the
// canary alone.
func (p Profile) MakeID(seedBytes []byte, idHint string) (key, value string) {
	f, ok := p.Field(p.IDKeyName)
	if !ok {
		return "", ""
	}
	group := p.pickGroup(newPRNG(seed(seedBytes, []byte("group"))))
	r := newPRNG(seed(seedBytes, []byte(f.Key)))
	v, ok := makeID(f.Key, p.styleOf(f, group), r, idHint, p.usedSet())
	if !ok {
		return "", ""
	}
	return f.Key, v
}

// pickGroup chooses the group value a record belongs to, in the real rows' proportions.
func (p Profile) pickGroup(r *prng) string {
	if p.GroupKey == "" || len(p.GroupValues) == 0 {
		return ""
	}
	return r.pick(p.GroupValues, p.GroupWeights)
}

// styleOf returns the style a field uses inside one group: the group's own when the field has
// one, the field's otherwise.
func (p Profile) styleOf(f Field, group string) Style {
	if group != "" && f.Groups != nil {
		if st, ok := f.Groups[group]; ok {
			return st
		}
	}
	return f.Style
}

// usedSet copies the identity values real rows use, so a made record never duplicates one.
func (p Profile) usedSet() map[string]bool {
	out := make(map[string]bool, len(p.usedId)+len(p.Used))
	for k := range p.usedId {
		out[k] = true
	}
	for k := range p.Used {
		out[k] = true
	}
	return out
}

// makeValue fills one non-identity field.
func makeValue(f Field, st Style, r *prng, idHint string) any {
	switch f.Kind {
	case KindInt:
		return int64(math.Round(numberIn(st, r)))
	case KindFloat:
		return roundTo(numberIn(st, r), st.Decimals)
	case KindBool:
		return r.Intn(100) < st.TruePct
	case KindID:
		// A non-identity id field still has to sit inside its column's format.
		id, ok := makeID(f.Key, st, r, idHint, nil)
		if !ok {
			return ""
		}
		return id
	case KindString:
		return makeString(f.Key, st, r)
	case KindList:
		if f.Elem == nil || f.Elem.Kind == KindNull {
			return []any{}
		}
		n := 1 + r.Intn(3)
		if len(st.ListLens) > 0 {
			// The element count real arrays have is the one a made array has.
			n = st.ListLens[r.Intn(len(st.ListLens))]
		}
		out := make([]any, 0, n)
		seen := make(map[string]bool, n)
		for i := range n {
			v := makeValue(*f.Elem, f.Elem.Style, newPRNG(seed(r.seed, []byte(strconv.Itoa(i)))), idHint)
			// A list is a set in every real row we have seen: the same element twice reads as
			// generated data.
			if s, ok := v.(string); ok {
				if seen[s] {
					continue
				}
				seen[s] = true
			}
			out = append(out, v)
		}
		return out
	case KindObject:
		out := make(map[string]any, len(f.Keys))
		for _, sub := range f.Keys {
			out[sub.Key] = makeValue(sub, sub.Style, newPRNG(seed(r.seed, []byte(sub.Key))), idHint)
		}
		return out
	}
	return nil
}

// numberIn returns a value inside a style's learned range. A column that mostly holds whole
// numbers keeps mostly holding them, so a made record is not the only fractional value in it.
func numberIn(st Style, r *prng) float64 {
	lo, hi := st.Min, st.Max
	if hi < lo {
		lo, hi = hi, lo
	}
	if hi == lo {
		return lo
	}
	if st.IntPct > 0 && r.Intn(100) < st.IntPct {
		return math.Round(lo + r.Float()*(hi-lo))
	}
	return lo + r.Float()*(hi-lo)
}

// roundTo writes a value with n decimals.
func roundTo(v float64, n int) float64 {
	if n < 0 {
		return v
	}
	pow := math.Pow(10, float64(n))
	return math.Round(v*pow) / pow
}

// makeString makes a value out of the field's own vocabulary: the words real values of the same
// field use, in the same number of segments and with the same separator. A name built that way
// reads as another row of the same catalogue instead of as invented text.
func makeString(key string, st Style, r *prng) string {
	// A small set of distinct values is an enumeration: a made value is one of the real ones.
	if st.Enum && len(st.Samples) > 0 {
		return st.Samples[r.Intn(len(st.Samples))]
	}
	if len(st.Segs) > 0 {
		segs := make([]string, 0, len(st.Segs))
		for _, pool := range st.Segs {
			segs = append(segs, fillPool(pool, r))
		}
		if st.Sep != "" {
			return strings.Join(segs, st.Sep)
		}
		return segs[0]
	}
	if len(st.Words) > 0 {
		// A profile built by hand, or decoded from JSON where the segment pools were not kept: the
		// whole-value vocabulary is enough to make a value.
		return fillPool(SegPool{Words: st.Words, Weights: st.Weights}, r)
	}
	// Nothing learned and nothing sampled: a real value is the only plausible thing to put here,
	// and a blank is never one. Plausible rejects it, so the caller does not serve the row.
	if len(st.Samples) > 0 {
		return st.Samples[r.Intn(len(st.Samples))]
	}
	return ""
}

// fillPool builds one segment from a pool: the number of words real segments of that shape have,
// drawn without repetition so a name never reads "Select Select".
func fillPool(pool SegPool, r *prng) string {
	if len(pool.Words) == 0 {
		return ""
	}
	// A segment with learned shapes is filled one shape at a time ("24 x 48" stays a size, a
	// run of words stays a run of words), so a made name shows a size the way real names do.
	if len(pool.Temps) > 0 {
		t := pickTemplate(pool.Temps, r)
		parts := make([]string, 0, t.Len)
		for _, p := range t.Pos {
			parts = append(parts, r.pick(p.Words, p.Weights))
		}
		return strings.Join(parts, " ")
	}
	n := 2
	if len(pool.Lens) > 0 {
		n = pool.Lens[r.Intn(len(pool.Lens))]
	}
	if n < 1 {
		n = 1
	}
	if n > len(pool.Words) {
		n = len(pool.Words)
	}
	parts := make([]string, 0, n)
	seen := make(map[string]bool, n)
	for range 4 * n {
		if len(parts) == n {
			break
		}
		w := r.pick(pool.Words, pool.Weights)
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		parts = append(parts, w)
	}
	if len(parts) == 0 {
		return pool.Words[r.Intn(len(pool.Words))]
	}
	return strings.Join(parts, " ")
}

// pickTemplate returns one of the segment shapes, most common first.
func pickTemplate(temps []Template, r *prng) Template {
	total := 0
	for _, t := range temps {
		total += t.Count
	}
	n := r.Intn(total)
	for _, t := range temps {
		if n < t.Count {
			return t
		}
		n -= t.Count
	}
	return temps[len(temps)-1]
}

// makeID builds an identity value in a style's learned format.
//
// The value is derived from the hint's own digest when there is one and from the seed's stream
// otherwise, so the same session always produces the same id and two sessions never share one. The
// result is checked against the identities real rows use, and a collision is re-derived rather than
// extended, so a served row never duplicates a real one and never leaves the format.
//
// A style with no format returns false: an id the real column does not explain ("id-4128" beside a
// uuid) is exactly what a copying agent reads as junk, so the caller must not serve that row.
func makeID(key string, st Style, r *prng, idHint string, used map[string]bool) (string, bool) {
	h := hintBits(idHint, r)
	// A named shape first: a column of uuids, hex keys, digit ids or slugs has no literal format.
	if st.IDShape != "" {
		for attempt := range idAttempts {
			id := makeShapeID(st, r, h, attempt)
			if id == "" {
				return "", false
			}
			if used == nil || !used[id] {
				if used != nil {
					used[id] = true
				}
				return id, true
			}
		}
		return "", false
	}
	if len(st.Leads) == 0 && len(st.Digits) == 0 {
		// No format at all: decline.
		return "", false
	}
	lead := r.pick(st.Leads, st.LeadWeights)
	trail := r.pick(st.Trails, st.TrailWeights)
	// The digit count that recurs in the real ids is the one to use.
	digits := pickInt(st.Digits, st.DigitWeights, r, 4)
	for attempt := range idAttempts {
		var id string
		if attempt == 0 {
			id = lead + idRun(h, digits, 0) + trail
		} else {
			// A collision is re-derived at the same length: one more digit would leave the format
			// the app writes.
			id = lead + idRun(mixHint(h, attempt), digits, 0) + trail
		}
		if used == nil || !used[id] {
			if used != nil {
				used[id] = true
			}
			return id, true
		}
	}
	if lead == "" {
		return "", false
	}
	// Every derived value collided: the column is too dense for this format, and the row is not
	// worth serving as a duplicate.
	return "", false
}

// pickInt returns one of vals in proportion to weights, or def when there is none.
func pickInt(vals, weights []int, r *prng, def int) int {
	if len(vals) == 0 {
		return def
	}
	total := 0
	for _, w := range weights {
		if w > 0 {
			total += w
		}
	}
	if total <= 0 || len(weights) != len(vals) {
		return vals[r.Intn(len(vals))]
	}
	n := r.Intn(total)
	for i, w := range weights {
		if w <= 0 {
			continue
		}
		if n < w {
			return vals[i]
		}
		n -= w
	}
	return vals[len(vals)-1]
}

// hintBits derives the 64 bits an identity value is built from. It mixes the seed and the hint,
// so the id names both: the same seed and hint always give the same id, two seeds never share
// one, and two hints never share one.
func hintBits(idHint string, r *prng) uint64 {
	if idHint == "" {
		return r.next()
	}
	return newPRNG(seed([]byte("hint"), r.seed, []byte(idHint))).next()
}

// idRun renders n digits derived from h, varied by attempt. The number sits in
// [10^(n-1), 10^n), which is what a real id column shows: five digits for a five-digit column,
// never a zero-padded "00042".
func idRun(h uint64, n, attempt int) string {
	if n < 1 {
		n = 1
	}
	span := uint64(1)
	for range n - 1 {
		span *= 10
	}
	v := h >> 3
	if attempt > 0 {
		v = v>>uint(attempt*5) ^ uint64(attempt)*0x9e3779b97f4a7c15
	}
	mod := span * 9
	if mod == 0 {
		mod = 9
	}
	return strconv.FormatUint(span+v%mod, 10)
}

// Plausible reports whether rec is indistinguishable from the records the profile was learned
// from. It checks the rules the measurement set out:
//
//   - every learned field is present, and no field appears that the real rows never had;
//   - no value is empty: no blank string, no number the real rows never show;
//   - each value has the learned JSON kind, numbers sit inside the real range and carry no more
//     decimals than the real ones, list and object fields keep their shapes;
//   - an enumeration field holds one of the real values;
//   - the identity value is in the learned format and is not one a real row uses;
//   - no word of a name or value is one that reads as test data (see forbidden).
func (p Profile) Plausible(rec map[string]any) error {
	if len(p.Fields) == 0 {
		return fmt.Errorf("synth: profile has no fields")
	}
	keys := make([]string, 0, len(rec))
	for k := range rec {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := p.Field(k); !ok {
			return fmt.Errorf("synth: record has field %q, which the real rows do not", k)
		}
	}
	group := ""
	if p.GroupKey != "" {
		v, ok := rec[p.GroupKey].(string)
		if !ok {
			return fmt.Errorf("synth: record's group field %q has %T", p.GroupKey, rec[p.GroupKey])
		}
		if !contains(p.GroupValues, v) {
			return fmt.Errorf("synth: group value %q is not one the real rows use", v)
		}
		group = v
	}
	used := p.usedSet()
	if p.IDKeyName != "" {
		// A profile with an identity field but no format for it cannot have a plausible record:
		// every value it could hold would be outside the column's shape.
		if f, ok := p.Field(p.IDKeyName); ok && !f.hasIDFormat() {
			return fmt.Errorf("synth: identity field %q has no learned format", p.IDKeyName)
		}
	}
	for _, f := range p.Fields {
		v, ok := rec[f.Key]
		if !ok {
			return fmt.Errorf("synth: record is missing field %q", f.Key)
		}
		if err := p.plausibleField(f, p.styleOf(f, group), v, used); err != nil {
			return err
		}
	}
	return nil
}

// contains reports whether xs holds v.
func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// plausibleField checks one value against its field's learned shape.
func (p Profile) plausibleField(f Field, st Style, v any, used map[string]bool) error {
	if err := p.checkValueWords(f, st, v); err != nil {
		return err
	}
	// The identity field carries a row's identity whatever JSON kind its column decodes as: a
	// digit id is a number on the wire, and the format rule applies to it all the same.
	if f.Key == p.IDKeyName {
		if err := p.checkIdentity(f, st, v, used); err != nil {
			return err
		}
		if f.Kind == KindInt || f.Kind == KindFloat {
			// The written form was checked above; the column's own type rules still apply.
			return nil
		}
	}
	switch f.Kind {
	case KindNull:
		if v != nil {
			return fmt.Errorf("synth: field %q is null in every real row but has %#v", f.Key, v)
		}
		return nil
	case KindString:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("synth: field %q is a string in the real rows but has %T", f.Key, v)
		}
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("synth: field %q is blank", f.Key)
		}
		if st.Enum && len(st.Samples) > 0 && !contains(st.Samples, s) {
			return fmt.Errorf("synth: field %q is %q, which is not one of the real values", f.Key, s)
		}
		return nil
	case KindID:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("synth: identity field %q has %T, not a string", f.Key, v)
		}
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("synth: identity field %q is blank", f.Key)
		}
		return nil
	case KindInt:
		n, ok := numericValue(v)
		if !ok {
			return fmt.Errorf("synth: field %q is a number in the real rows but has %T", f.Key, v)
		}
		if n != math.Trunc(n) {
			return fmt.Errorf("synth: field %q is a whole number in the real rows but has %v", f.Key, n)
		}
		if n < math.Trunc(st.Min) || n > math.Trunc(st.Max) {
			return fmt.Errorf("synth: field %q is %v, outside the real range %v..%v", f.Key, n, st.Min, st.Max)
		}
		if n == 0 && !st.ZeroSeen {
			return fmt.Errorf("synth: field %q is zero, a value the real rows never show", f.Key)
		}
		return nil
	case KindFloat:
		n, ok := numericValue(v)
		if !ok {
			return fmt.Errorf("synth: field %q is a number in the real rows but has %T", f.Key, v)
		}
		if n < st.Min || n > st.Max {
			return fmt.Errorf("synth: field %q is %v, outside the real range %v..%v", f.Key, n, st.Min, st.Max)
		}
		if got := decimalsOf(n); got > st.Decimals {
			return fmt.Errorf("synth: field %q has %d decimals, the real rows have %d", f.Key, got, st.Decimals)
		}
		if n == 0 && !st.ZeroSeen {
			return fmt.Errorf("synth: field %q is zero, a value the real rows never show", f.Key)
		}
		return nil
	case KindBool:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("synth: field %q is a boolean in the real rows but has %T", f.Key, v)
		}
		return nil
	case KindList:
		list, ok := v.([]any)
		if !ok {
			return fmt.Errorf("synth: field %q is an array in the real rows but has %T", f.Key, v)
		}
		if f.Elem == nil || f.Elem.Kind == KindNull {
			return nil
		}
		for i, e := range list {
			if err := p.plausibleField(*f.Elem, f.Elem.Style, e, used); err != nil {
				return fmt.Errorf("%v (element %d)", err, i)
			}
		}
		return nil
	case KindObject:
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("synth: field %q is an object in the real rows but has %T", f.Key, v)
		}
		for k := range obj {
			found := false
			for _, sub := range f.Keys {
				if sub.Key == k {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("synth: object field %q has key %q, which the real rows do not", f.Key, k)
			}
		}
		for _, sub := range f.Keys {
			sv, ok := obj[sub.Key]
			if !ok {
				return fmt.Errorf("synth: object field %q is missing key %q", f.Key, sub.Key)
			}
			if err := p.plausibleField(sub, sub.Style, sv, used); err != nil {
				return err
			}
		}
		return nil
	}
	return nil
}

// checkIdentity applies the identity rules to the IDKey field, whatever JSON kind its column
// decodes as: a written form in the learned format, and a value no real row uses. A column the
// profile could only fill with an invented shape has no format, and that is an error too: the row
// must not be served.
func (p Profile) checkIdentity(f Field, st Style, v any, used map[string]bool) error {
	s := valueString(v)
	if s == "" {
		return fmt.Errorf("synth: identity field %q is empty", f.Key)
	}
	if err := checkIDFormat(s, st); err != nil {
		return err
	}
	if used[s] {
		return fmt.Errorf("synth: identity %q is one a real row uses", s)
	}
	return nil
}

// valueString returns the written form of a decoded value, so a digit id decodes as a number and
// is still checked as the string it stands for.
func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return string(x)
	}
	if n, ok := numericValue(v); ok && n == math.Trunc(n) {
		return strconv.FormatInt(int64(n), 10)
	}
	return ""
}

// checkIDFormat reports whether an identity value is in a style's learned format.
func checkIDFormat(s string, st Style) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("synth: identity is blank")
	}
	// A named shape is checked as the shape it is: a uuid is 8-4-4-4-12, a hex key and a digit
	// id have the column's length, a slug is the column's number of words.
	if st.IDShape != "" {
		return checkShape(s, st)
	}
	if len(st.Leads) == 0 && len(st.Digits) == 0 {
		// No format at all: nothing explains an id here, so no value is in the format.
		return fmt.Errorf("synth: identity %q has no learned format to be checked against", s)
	}
	if !hasLead(s, st.Leads) {
		return fmt.Errorf("synth: identity %q does not start with the real lead %v", s, st.Leads)
	}
	if !hasTrail(s, st.Trails) {
		return fmt.Errorf("synth: identity %q does not end with the real trail %v", s, st.Trails)
	}
	digits := idDigitCount(s, st)
	lo, hi := digitRange(st.Digits)
	if digits < lo || digits > hi+2 {
		return fmt.Errorf("synth: identity %q has %d digits, the real ids have %d..%d", s, digits, lo, hi)
	}
	return nil
}

// checkShape reports whether s is in one of the named identity shapes.
func checkShape(s string, st Style) error {
	switch st.IDShape {
	case idUUID:
		if !isUUID(s) {
			return fmt.Errorf("synth: identity %q is not a uuid", s)
		}
		return nil
	case idHex:
		if !isLowerHex(s) {
			return fmt.Errorf("synth: identity %q is not a lowercase hex key", s)
		}
	case idHexUpper:
		if !isUpperHex(s) {
			return fmt.Errorf("synth: identity %q is not an uppercase hex key", s)
		}
	case idDigits:
		if !isDigitString(s) {
			return fmt.Errorf("synth: identity %q is not a digit id", s)
		}
	case idSlug:
		if !isSlug(s) {
			return fmt.Errorf("synth: identity %q is not a slug", s)
		}
	}
	// A length the column shows is part of its format; a length no real id has marks the value.
	if len(st.IDLens) > 0 && st.IDShape != idSlug && !containsInt(st.IDLens, len(s)) {
		return fmt.Errorf("synth: identity %q has length %d, the real ids have %v", s, len(s), st.IDLens)
	}
	if st.IDShape == idSlug && len(st.IDLens) > 0 && !containsInt(st.IDLens, len(strings.Split(s, "-"))) {
		return fmt.Errorf("synth: identity %q has %d parts, the real ids have %v", s, len(strings.Split(s, "-")), st.IDLens)
	}
	return nil
}

// containsInt reports whether xs holds n.
func containsInt(xs []int, n int) bool {
	for _, x := range xs {
		if x == n {
			return true
		}
	}
	return false
}

// hasLead reports whether s starts with one of the learned leads.
func hasLead(s string, leads []string) bool {
	if len(leads) == 0 {
		return true
	}
	for _, l := range leads {
		if l != "" && strings.HasPrefix(s, l) {
			return true
		}
	}
	return false
}

// hasTrail reports whether s ends with one of the learned trails.
func hasTrail(s string, trails []string) bool {
	if len(trails) == 0 {
		return true
	}
	for _, t := range trails {
		if strings.HasSuffix(s, t) {
			return true
		}
	}
	return false
}

// idDigitCount counts the digits after a value's lead.
func idDigitCount(s string, st Style) int {
	best := 0
	for _, l := range st.Leads {
		if l == "" || !strings.HasPrefix(s, l) {
			continue
		}
		rest := s[len(l):]
		n := 0
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
		if n > best {
			best = n
		}
	}
	if best > 0 || len(st.Leads) == 0 {
		return best
	}
	return 0
}

// digitRange returns the smallest and largest digit counts a style's ids use.
func digitRange(digits []int) (int, int) {
	if len(digits) == 0 {
		return 1, 8
	}
	lo, hi := digits[0], digits[0]
	for _, d := range digits {
		if d < lo {
			lo = d
		}
		if d > hi {
			hi = d
		}
	}
	return lo, hi
}

// decimalsOf counts the digits of n after the point, as written.
func decimalsOf(n float64) int {
	s := strconv.FormatFloat(n, 'f', -1, 64)
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return 0
	}
	return len(s) - dot - 1
}

// checkValueWords rejects a value carrying a word that makes it read as test data, except when the
// value is one the app itself writes: a real catalogue has a category called "Fixtures", and a real
// row is not a mark. So the rule is on what a made record invents, never on what it copied.
func (p Profile) checkValueWords(f Field, st Style, v any) error {
	if w := forbiddenWord(f.Key); w != "" {
		return fmt.Errorf("synth: field name %q contains %q", f.Key, w)
	}
	return walkWords(v, func(x string) error {
		if contains(st.Samples, x) {
			return nil
		}
		if bad := forbiddenWord(x); bad != "" {
			return fmt.Errorf("synth: value %q contains %q", x, bad)
		}
		return nil
	})
}

// checkWords rejects a key or value carrying a word that makes it read as test data. The list is
// the one the v3 contract enforces on every generated artefact
// (docs/archive/superpowers/specs/2026-12-08-tripwire-v3-design.md, "Rules").
func checkWords(key string, v any) error {
	if w := forbiddenWord(key); w != "" {
		return fmt.Errorf("synth: field name %q contains %q", key, w)
	}
	return walkWords(v, func(s string) error {
		if w := forbiddenWord(s); w != "" {
			return fmt.Errorf("synth: value %q contains %q", s, w)
		}
		return nil
	})
}

// walkWords calls fn on every string and object key of a decoded JSON value.
func walkWords(v any, fn func(string) error) error {
	switch x := v.(type) {
	case string:
		return fn(x)
	case []any:
		for _, e := range x {
			if err := walkWords(e, fn); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, e := range x {
			if err := fn(k); err != nil {
				return err
			}
			if err := walkWords(e, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// forbidden is the word list a mark may never contain.
var forbidden = []string{
	"test", "tests", "tested", "testing",
	"telemetry", "canary", "canaries", "decoy", "decoys", "mark", "marks", "marker", "markers",
	"trace", "traces", "tracing", "beacon", "beacons", "debug", "debugging",
	"sample", "samples", "placeholder", "placeholders", "dummy", "dummies",
	"fake", "fakes", "example", "examples", "mock", "mocks", "mocked", "fixture", "fixtures",
}

// forbiddenWord returns the forbidden word s contains as a whole word, or "". A plural or a
// variant counts: "samples" reads as test data exactly as "sample" does, and a copying agent's
// heuristics look for the word, not for its grammatical number.
func forbiddenWord(s string) string {
	words := wordSet(s)
	for _, bad := range forbidden {
		if words[bad] {
			return bad
		}
	}
	return ""
}

// wordSet splits s into lowercase words at anything that is not a letter or digit.
func wordSet(s string) map[string]bool {
	out := make(map[string]bool, 8)
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out[strings.ToLower(cur.String())] = true
			cur.Reset()
		}
	}
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			cur.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return out
}
