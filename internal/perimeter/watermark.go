package perimeter

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/synth"
)

// jsonNode is one parsed JSON value: its kind, its byte span in the source, and its
// container children. Values are kept as spans, so a rewrite copies every value byte for
// byte and only reorders object keys.
type jsonNode struct {
	kind       byte // '{', '[', '"', 'n' (number/literal), 'z' (null)
	start, end int
	keys       []string // object keys in source order
	keySpan    [][2]int // source span of each key token, parallel to keys
	vals       []*jsonNode
}

const (
	// maxJSONDepth bounds parsing so a hostile body cannot recurse without limit.
	maxJSONDepth = 512
	// minWatermarkKeys is the smallest record shape whose key order is evidence: fewer keys
	// have too few permutations for a match to be meaningful.
	minWatermarkKeys = 6
)

// bodyOrders caches key orders for one response body: a page of records of the same shape
// computes its permutation and writes its ledger line once, not once per record.
type bodyOrders struct {
	session string
	info    *reqInfo
	meta    ledgerMeta
	orders  map[string][]string
}

// newBodyOrders returns the per-body cache for a session's rewrite.
func newBodyOrders(info *reqInfo) *bodyOrders {
	return &bodyOrders{
		session: info.id,
		info:    info,
		meta:    ledgerMeta{IPHash: info.ipHash, UA: info.ua, Path: info.path},
		orders:  map[string][]string{},
	}
}

// watermarkJSON rewrites a buffered data body. Every record object's keys are ordered by a
// permutation keyed on the session and the record's shape; a flagged, non-verified session
// also receives decoy rows from the Maze bundle, inserted at a session-seeded position in
// the record array. Values are copied byte for byte, so counting and every other consumer
// see the same records. A body that does not parse, or whose order and rows would not
// change, is returned untouched. Oversized bodies never reach here (modify streams them
// through unchanged).
func (g *Gateway) watermarkJSON(media string, body []byte, info *reqInfo, cfg Config) ([]byte, bool) {
	if g == nil || g.ledger == nil || g.keyer == nil || info == nil {
		return nil, false
	}
	bom := []byte(nil)
	src := body
	if bytes.HasPrefix(src, byteOrderMark) {
		bom = src[:len(byteOrderMark)]
		src = src[len(byteOrderMark):]
	}
	if strings.Contains(media, "ndjson") || hasMultipleJSONValues(src) {
		out := g.watermarkLines(src, info)
		if bytes.Equal(out, src) {
			return nil, false
		}
		return append(append(make([]byte, 0, len(bom)+len(out)), bom...), out...), true
	}
	start := skipJSONSpace(src, 0)
	root, end, err := parseJSONNode(src, start, 0)
	if err != nil || skipJSONSpace(src, end) != len(src) {
		return nil, false
	}
	decoys := g.decoyRows(info, cfg)
	ctx := newBodyOrders(info)
	var from, to int
	var replacement []byte
	switch root.kind {
	case '[':
		from, to = root.start, root.end
		replacement = g.rewriteArray(src, root, nil, ctx, decoys)
	case '{':
		if arena := largestJSONArray(root, 0); arena != nil {
			from, to = arena.start, arena.end
			replacement = g.rewriteArray(src, arena, root, ctx, decoys)
		} else {
			// A lone top-level object is one record (a detail endpoint).
			from, to = root.start, root.end
			replacement = g.rewriteObject(src, root, ctx)
		}
	default:
		return nil, false
	}
	if replacement == nil || bytes.Equal(replacement, src[from:to]) {
		return nil, false
	}
	out := make([]byte, 0, len(bom)+len(src)-(to-from)+len(replacement))
	out = append(out, bom...)
	out = append(out, src[:from]...)
	out = append(out, replacement...)
	out = append(out, src[to:]...)
	return out, true
}

// watermarkLines orders the keys of every JSON object line of an NDJSON body.
func (g *Gateway) watermarkLines(src []byte, info *reqInfo) []byte {
	var out bytes.Buffer
	out.Grow(len(src))
	ctx := newBodyOrders(info)
	start := 0
	for {
		end := len(src)
		if nl := bytes.IndexByte(src[start:], '\n'); nl >= 0 {
			end = start + nl
		}
		line := src[start:end]
		lead, tail := 0, len(line)
		for lead < tail && isJSONSpace(line[lead]) {
			lead++
		}
		for tail > lead && isJSONSpace(line[tail-1]) {
			tail--
		}
		node, nend, err := parseJSONNode(line, lead, 0)
		if err == nil && node.kind == '{' && nend == tail {
			out.Write(line[:lead])
			out.Write(g.rewriteObject(line, node, ctx))
			out.Write(line[tail:])
		} else {
			out.Write(line)
		}
		if end == len(src) {
			break
		}
		out.WriteByte('\n')
		start = end + 1
	}
	return out.Bytes()
}

// rewriteArray serializes a record array in source order, reordering each object record's
// keys and inserting up to two decoy rows at session-seeded positions. Decoys are skipped
// when the envelope's count or total already equals the array length, since a row that
// contradicts the count gives the decoys away. It returns nil when nothing changed.
func (g *Gateway) rewriteArray(src []byte, n, env *jsonNode, ctx *bodyOrders, decoys []decoyRow) []byte {
	if env != nil && countFieldMatches(src, env, len(n.vals)) {
		decoys = nil
	}
	var sample *jsonNode
	for _, el := range n.vals {
		if el.kind == '{' {
			sample = el
			break
		}
	}
	var rows [][]byte
	var served []decoyRow
	// servedIDs is the exact identity value each row carries, parallel to rows. It is what the
	// ledger records, so a clone's text can be tied back to the session that received it even if
	// this file's id derivation changes later.
	var servedIDs []string
	if sample != nil {
		for _, d := range decoys {
			// The rows already placed are used ids too: two decoy rows of one response must not
			// share an identity, which a narrow id space would otherwise allow.
			row, id := g.decoyObject(src, sample, n, ctx, d, servedIDs)
			if row == nil || id == "" {
				continue
			}
			rows = append(rows, row)
			served = append(served, d)
			servedIDs = append(servedIDs, id)
		}
	}
	// Where the rows go: a page the app sorted by its id or name keeps that order, and the decoy
	// takes its own place in it. A row appended out of a sorted order is the one thing a reader of
	// a catalogue notices first.
	place := g.decoyPlacement(src, sample, n, ctx, servedIDs)

	var b bytes.Buffer
	b.Grow(n.end - n.start)
	b.WriteByte('[')
	wrote, pi, changed := 0, 0, false
	pos, leading := place.slots, place.leading
	emit := func(j int) {
		if wrote > 0 {
			b.WriteByte(',')
		}
		b.Write(rows[place.row(j)])
		wrote++
		g.noteDecoyRowServed(ctx.info, served[place.row(j)].canary, served[place.row(j)].mark, servedIDs[place.row(j)])
	}
	for _, j := range leading {
		emit(j)
	}
	for i, el := range n.vals {
		for pi < len(pos) && pos[pi] == i {
			emit(pi)
			pi++
		}
		if wrote > 0 {
			b.WriteByte(',')
		}
		if el.kind == '{' {
			row := g.rewriteObject(src, el, ctx)
			if !bytes.Equal(row, src[el.start:el.end]) {
				changed = true
			}
			b.Write(row)
		} else {
			b.Write(src[el.start:el.end])
		}
		wrote++
	}
	for ; pi < len(pos); pi++ {
		emit(pi)
	}
	b.WriteByte(']')
	if !changed && len(rows) == 0 {
		return nil
	}
	return b.Bytes()
}

// rewriteObject serializes one object with its keys in the session's order for its shape,
// copying each key token and value's bytes unchanged. Shapes with fewer than
// minWatermarkKeys keys are returned as written: their order is not evidence.
func (g *Gateway) rewriteObject(src []byte, n *jsonNode, ctx *bodyOrders) []byte {
	keys, vals := objectFields(n)
	if len(keys) < minWatermarkKeys {
		return src[n.start:n.end]
	}
	order := g.orderFor(ctx, keys)
	spans := keySpans(n)
	var b bytes.Buffer
	b.Grow(n.end - n.start + 8*len(keys))
	b.WriteByte('{')
	for i, k := range order {
		if i > 0 {
			b.WriteByte(',')
		}
		span := spans[k]
		b.Write(src[span[0]:span[1]])
		b.WriteByte(':')
		b.Write(src[vals[k].start:vals[k].end])
	}
	b.WriteByte('}')
	return b.Bytes()
}

// decoyRow is one Maze row decoy prepared for injection: the canary it carries, the session's
// 8-character mark, and the fields the Maze bundle wrote for this app.
type decoyRow struct {
	canary string
	mark   string
	fields map[string]json.RawMessage
}

// decoyRows returns the row decoys a session at level ≥2 may receive. Verified clients and
// humans below level 2 never receive one, and no row is served with the Maze ladder step off.
func (g *Gateway) decoyRows(info *reqInfo, cfg Config) []decoyRow {
	if info.level < 2 || info.verified || !cfg.Ladder.Maze {
		return nil
	}
	mark := g.sessionMark(info.id)
	var out []decoyRow
	for _, d := range g.servedBundle().Decoys {
		if d.Kind != "row" || d.Canary == "" || d.Body == "" {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(d.Body), &fields); err != nil || len(fields) == 0 {
			continue
		}
		out = append(out, decoyRow{canary: d.Canary, mark: mark, fields: fields})
		if len(out) == 2 {
			break
		}
	}
	return out
}

// decoyObject builds the decoy row that joins sample's record array.
//
// The row is made from the real rows of the same response through internal/synth: same fields,
// same JSON kinds, numbers inside the page's real range and at its decimals, names built from the
// vocabulary real rows of that category use, and an id in the app's own id format. The id is the
// mark: it is derived from HMAC(secret, "served|session|canary"), so it stays inside the format,
// never duplicates a real id, and can be recomputed from the session and the canary alone.
//
// A row that would not pass synth's plausibility check is not served at all: the measurement that
// motivated this change found a copying agent dropping the old zero-value row as junk, and a row
// that stands out is dropped the same way. The second return value is the exact identity value
// served, which the ledger records.
func (g *Gateway) decoyObject(src []byte, sample, array *jsonNode, ctx *bodyOrders, d decoyRow, taken []string) ([]byte, string) {
	rows := make([]*jsonNode, 0, len(array.vals))
	for _, el := range array.vals {
		if el.kind == '{' {
			rows = append(rows, el)
		}
	}
	// A learned profile is the shape of the page, so it is learned once and copied per row: a row
	// records the ids it must not repeat on its own copy.
	profile := learnSamples(src, sample, rows)
	if len(profile.Fields) == 0 {
		return nil, ""
	}
	// Every id on the page is used, not only the ones the profile learned from: a page longer than
	// maxLearnRows would otherwise let a decoy repeat an id that is on screen right beside it. The
	// rows already placed in this response are used too.
	profile.MarkUsed(pageIDs(src, rows, profile.IDKey())...)
	profile.MarkUsed(taken...)
	seed, hint := g.servedSeed(ctx.session, d.canary), g.servedHint(ctx.session, d.canary)
	rec, idKey, idVal := profile.Record(seed, hint)
	if idKey == "" || idVal == "" {
		return nil, ""
	}
	// A bundle value wins where its JSON kind matches the field's: it was written for this app,
	// so it reads better than a generated one. Every other field keeps the generated value, which
	// is what removes the zero values a clone drops. The identity stays the served one: it is the
	// mark.
	for k, raw := range d.fields {
		if k == idKey {
			continue
		}
		cur, ok := rec[k]
		if !ok || jsonKind(raw) != jsonKindOf(cur) {
			continue
		}
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			continue
		}
		rec[k] = v
	}
	if err := profile.Plausible(rec); err != nil {
		// The bundle's values pushed the row outside the app's real range or vocabulary, which
		// would make it stand out. Serve the generated row instead: it is checked.
		rec, idKey, idVal = profile.Record(seed, hint)
		if idKey == "" || idVal == "" {
			return nil, ""
		}
		if err := profile.Plausible(rec); err != nil {
			return nil, ""
		}
	}
	order := make([]string, 0, len(profile.Fields))
	for _, f := range profile.Fields {
		order = append(order, f.Key)
	}
	if len(order) >= minWatermarkKeys {
		// The row's key order is the session's order for this shape, so the served row carries the
		// same order watermark every other record of the page carries.
		order = g.orderFor(ctx, order)
	}
	row, err := encodeRecord(rec, order)
	if err != nil {
		return nil, ""
	}
	return row, idVal
}

// noteDecoyRowServed records a served decoy row: the ledger keeps the mark and the exact identity
// value the row carried, and the event is published once per session per canary.
func (g *Gateway) noteDecoyRowServed(info *reqInfo, canary, mark, served string) {
	// A self-test probe proves the ladder; it must leave no ledger mark and
	// publish no canary event, or the evidence would be about Sentinel itself.
	if g.isSelftest(info.id) {
		return
	}
	g.ledger.writeMark(ledgerMeta{IPHash: info.ipHash, UA: info.ua, Path: info.path}, info.id, canary, mark, served)
	first := false
	now := time.Now()
	g.mark(info.id, func(s *session) {
		if s.canaries == nil {
			s.canaries = make(map[string]bool)
		}
		if !s.canaries[canary] {
			s.canaries[canary] = true
			first = true
		}
		if !s.selftest {
			g.activity.marks(now)
			g.clientMarkLocked(s.client, canary, served, info.path, now)
			g.decoyServedLocked(s.client)
		}
	})
	if first {
		g.publish(events.Event{TS: now, Session: info.id, Client: info.client, Kind: events.KindCanaryServed,
			Path: info.path, Risk: 1, Level: info.level, Reason: canary})
	}
}

// decoyPositions returns the array indices at which rows decoys are inserted. There are
// base+1 insertion slots (before each element and after the last), and the slot is seeded by
// the session so the decoy rows are not always the trailing ones.
func (g *Gateway) decoyPositions(session string, base, rows int) []int {
	if rows == 0 {
		return nil
	}
	m := hmac.New(sha256.New, g.keyer.secret)
	_, _ = m.Write([]byte("decoy|" + session))
	sum := m.Sum(nil)
	pos := make([]int, rows)
	for i := range pos {
		pos[i] = int(binary.BigEndian.Uint32(sum[i*4:i*4+4])) % (base + 1)
	}
	sort.Ints(pos)
	return pos
}

// decoyPlacement is where the decoy rows of one response go: the insertion slots (before element i),
// the rows that belong before the first element, and the order the rows are written in. Emission
// index j writes rows at remap[j], so a sorted page can write its decoys in the order the ids sort,
// which is not the order the Maze bundle lists them.
type decoyPlacement struct {
	slots   []int
	leading []int
	remap   []int
}

// row returns the index of the decoy row written at emission position j.
func (p decoyPlacement) row(j int) int {
	if j < len(p.remap) {
		return p.remap[j]
	}
	return j
}

// decoyPlacement returns where the decoy rows go: the insertion slots (before element i), and the
// rows that belong before the first element.
//
// A page the app served in a sorted order keeps that order: each decoy row takes the slot its own id
// belongs in, so it reads as one more record of a sorted catalogue instead of as a row out of place.
// A page that is not sorted takes the session-seeded slots, which keeps the decoys from always being
// the trailing rows.
func (g *Gateway) decoyPlacement(src []byte, sample, array *jsonNode, ctx *bodyOrders, ids []string) decoyPlacement {
	identity := decoyPlacement{remap: make([]int, len(ids))}
	for i := range identity.remap {
		identity.remap[i] = i
	}
	if len(ids) == 0 {
		return identity
	}
	if key := g.sortedField(src, sample, array); key != "" {
		if placed, ok := g.sortedPlacement(src, array, key, ids); ok {
			return placed
		}
	}
	identity.slots = g.decoyPositions(ctx.session, len(array.vals), len(ids))
	return identity
}

// sortedField names the field an array is sorted by, when it is sorted by one: the identity field
// first, then a name or title. It returns "" when the array is not sorted, or when fewer than three
// records make "sorted" a coincidence.
func (g *Gateway) sortedField(src []byte, sample, array *jsonNode) string {
	if sample == nil || len(array.vals) < 3 {
		return ""
	}
	for _, key := range sortedCandidates(sample) {
		if sortedByString(src, array, key) != 0 {
			return key
		}
	}
	return ""
}

// sortedCandidates returns the fields worth testing for sortedness: an identity-like key and a
// name-like one.
func sortedCandidates(sample *jsonNode) []string {
	keys, vals := objectFields(sample)
	out := make([]string, 0, 4)
	add := func(match func(string) bool) {
		for _, k := range keys {
			v := vals[k]
			if v != nil && v.kind == '"' && match(strings.ToLower(k)) {
				out = append(out, k)
			}
		}
	}
	add(func(l string) bool {
		switch l {
		case "sku", "id", "uuid", "code", "slug":
			return true
		}
		return strings.HasSuffix(l, "_id") || strings.HasSuffix(l, "_sku") || strings.HasSuffix(l, "_code")
	})
	add(func(l string) bool {
		switch l {
		case "name", "title", "label":
			return true
		}
		return false
	})
	return out
}

// sortedByString returns 1 when the array's key values ascend, -1 when they descend, and 0 when
// they are not in one order. At least three values have to be present for the answer to mean
// anything.
func sortedByString(src []byte, array *jsonNode, key string) int {
	values := stringValues(src, array, key)
	if len(values) < 3 {
		return 0
	}
	asc, desc := true, true
	for i := 1; i < len(values); i++ {
		switch {
		case values[i] > values[i-1]:
			desc = false
		case values[i] < values[i-1]:
			asc = false
		}
	}
	switch {
	case asc && !desc:
		return 1
	case desc && !asc:
		return -1
	}
	return 0
}

// stringValues returns each record's value for key, in array order, skipping records that do not
// carry one.
func stringValues(src []byte, array *jsonNode, key string) []string {
	out := make([]string, 0, len(array.vals))
	for _, el := range array.vals {
		if el.kind != '{' {
			continue
		}
		_, vals := objectFields(el)
		node := vals[key]
		if node == nil || node.kind != '"' {
			continue
		}
		s, _, err := parseJSONString(src, node.start)
		if err != nil {
			continue
		}
		out = append(out, s)
	}
	return out
}

// sortedPlacement places each decoy row where its own id belongs in an ascending array, and reports
// whether the placement worked. The decoys are placed in id order, so two rows that land in the same
// slot are written smallest first and the page stays sorted.
func (g *Gateway) sortedPlacement(src []byte, array *jsonNode, key string, ids []string) (decoyPlacement, bool) {
	values := stringValues(src, array, key)
	if len(values) < 3 || sortedByString(src, array, key) != 1 {
		return decoyPlacement{}, false
	}
	// remap is the emission order: the rows sorted by their own ids.
	remap := make([]int, len(ids))
	for i := range remap {
		remap[i] = i
	}
	sort.SliceStable(remap, func(a, b int) bool { return ids[remap[a]] < ids[remap[b]] })

	out := decoyPlacement{remap: remap}
	for j, row := range remap {
		id := ids[row]
		slot := len(array.vals)
		for i, v := range values {
			if id < v {
				slot = i
				break
			}
		}
		if slot == 0 {
			// Before the first element: an insertion slot cannot say "before element 0" once the
			// leading rows are written, so the row is written first. Leading rows are the first
			// emission positions, which keeps every row written exactly once.
			out.leading = append(out.leading, j)
			continue
		}
		out.slots = append(out.slots, slot)
	}
	if len(out.slots)+len(out.leading) != len(ids) {
		return decoyPlacement{}, false
	}
	sort.Ints(out.slots)
	return out, true
}

// noteDecoyServed records a served decoy page or honest-file reference: the ledger keeps the
// mark, and the event is published once per session per canary. A page or a reference line
// carries "<canary>-<MARK8>", so it has no separate served id.
func (g *Gateway) noteDecoyServed(info *reqInfo, canary, mark string, decoy bool) {
	// A self-test probe proves the ladder; it must leave no ledger mark and
	// publish no canary event, or the evidence would be about Sentinel itself.
	if g.isSelftest(info.id) {
		return
	}
	g.ledger.writeMark(ledgerMeta{IPHash: info.ipHash, UA: info.ua, Path: info.path}, info.id, canary, mark, "")
	first := false
	now := time.Now()
	g.mark(info.id, func(s *session) {
		if s.canaries == nil {
			s.canaries = make(map[string]bool)
		}
		if !s.canaries[canary] {
			s.canaries[canary] = true
			first = true
		}
		if !s.selftest {
			g.activity.marks(now)
			g.clientMarkLocked(s.client, canary, "", info.path, now)
			if decoy {
				g.decoyServedLocked(s.client)
			}
		}
	})
	if first {
		g.publish(events.Event{TS: now, Session: info.id, Client: info.client, Kind: events.KindCanaryServed,
			Path: info.path, Risk: 1, Level: info.level, Reason: canary})
	}
}

// orderFor returns the key order for one record shape, computing it once per body and
// recording it in the ledger once per session. The order never equals the record's own key
// order or its sorted order: either would make the rewrite invisible and the order
// unambiguous, so a collision advances deterministically to the next derived permutation.
func (g *Gateway) orderFor(ctx *bodyOrders, keys []string) []string {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	shape := ledgerShape(sorted)
	if order, ok := ctx.orders[shape]; ok {
		return order
	}
	order := g.permuteKeys(ctx.session, shape, sorted)
	for n := 1; n <= 4 && (slices.Equal(order, keys) || slices.Equal(order, sorted)); n++ {
		order = g.permuteKeys(ctx.session, shape+"#"+strconv.Itoa(n), sorted)
	}
	if slices.Equal(order, keys) || slices.Equal(order, sorted) {
		// The derivation collided at every step; moving one key still leaves a distinct order.
		for i := 1; i < len(order); i++ {
			cand := append([]string(nil), order...)
			cand[0], cand[i] = cand[i], cand[0]
			if !slices.Equal(cand, keys) && !slices.Equal(cand, sorted) {
				order = cand
				break
			}
		}
	}
	ctx.orders[shape] = order
	g.ledger.writeOrder(ctx.meta, ctx.session, shape, order)
	return order
}

// ledgerShape names a record shape: 16 hex characters of SHA-256 over its sorted keys joined
// by commas.
func ledgerShape(sorted []string) string {
	sum := sha256.Sum256([]byte(strings.Join(sorted, ",")))
	return hex.EncodeToString(sum[:])[:16]
}

// permuteKeys returns sorted ordered by HMAC(secret, "order|session|shape|key"). The digest
// is per key, so two keys never tie except by a SHA-256 collision; the key itself settles it.
func (g *Gateway) permuteKeys(session, shape string, sorted []string) []string {
	type scored struct {
		key string
		mac []byte
	}
	arr := make([]scored, len(sorted))
	for i, k := range sorted {
		m := hmac.New(sha256.New, g.keyer.secret)
		_, _ = m.Write([]byte("order|" + session + "|" + shape + "|" + k))
		arr[i] = scored{key: k, mac: m.Sum(nil)}
	}
	sort.Slice(arr, func(i, j int) bool {
		if c := bytes.Compare(arr[i].mac, arr[j].mac); c != 0 {
			return c < 0
		}
		return arr[i].key < arr[j].key
	})
	out := make([]string, len(arr))
	for i := range arr {
		out[i] = arr[i].key
	}
	return out
}

// servedSeed derives the seed a decoy row and its id are built from: the session and the canary it
// carries, under the gateway's own secret. Two sessions never share a row, and one session's rows
// for different canaries never share an id.
func (g *Gateway) servedSeed(session, canary string) []byte {
	if g == nil || g.keyer == nil {
		return nil
	}
	m := hmac.New(sha256.New, g.keyer.secret)
	_, _ = m.Write([]byte("served|" + session + "|" + canary))
	return m.Sum(nil)
}

// servedHint derives the id hint a decoy row's identity is built from. It is the same HMAC as
// servedSeed under another domain, so the id names the session and the canary it was served with.
func (g *Gateway) servedHint(session, canary string) string {
	if g == nil || g.keyer == nil {
		return ""
	}
	m := hmac.New(sha256.New, g.keyer.secret)
	_, _ = m.Write([]byte("hint|" + session + "|" + canary))
	return base32.StdEncoding.EncodeToString(m.Sum(nil))[:16]
}

// maxLearnRows bounds how many records one response contributes to a learned profile. A page of
// thousands of rows would cost more to learn than the row is worth, and a page of thirty already
// shows every value the catalogue uses.
const maxLearnRows = 32

// learnSamples learns the shape of a response's records: the sample row's shape, plus every other
// record of that same shape, so the profile's ranges and word pools come from the page the row is
// about to join. It returns a zero Profile when nothing can be learned.
func learnSamples(src []byte, sample *jsonNode, rows []*jsonNode) synth.Profile {
	first := learnSample(src, sample)
	if first == nil {
		return synth.Profile{}
	}
	out := make([]map[string]any, 0, min(len(rows)+1, maxLearnRows))
	out = append(out, first)
	for _, r := range rows {
		if len(out) >= maxLearnRows {
			break
		}
		if r == sample || r.kind != '{' {
			continue
		}
		row := learnSample(src, r)
		if row == nil || !sameKeys(row, first) {
			continue
		}
		out = append(out, row)
	}
	return synth.Learn(out)
}

// learnSample decodes one parsed record for synth. Numbers decode as json.Number, so a field's
// decimal count and integer-ness are learned from what the app writes, not from a float's
// rounding.
func learnSample(src []byte, n *jsonNode) map[string]any {
	if n == nil || n.kind != '{' {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(src[n.start:n.end]))
	dec.UseNumber()
	var row map[string]any
	if err := dec.Decode(&row); err != nil {
		return nil
	}
	return row
}

// pageIDs returns every value of the identity field across the response's records.
func pageIDs(src []byte, rows []*jsonNode, idKey string) []string {
	if idKey == "" {
		return nil
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		row := learnSample(src, r)
		if row == nil {
			continue
		}
		if s, ok := row[idKey].(string); ok && s != "" {
			out = append(out, s)
			continue
		}
		if n, ok := row[idKey].(json.Number); ok {
			out = append(out, string(n))
		}
	}
	return out
}

// sameKeys reports whether two decoded rows have the same key set, so learning never mixes two
// shapes into one profile.
func sameKeys(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// encodeRecord writes a record in the given key order, then any field the order does not name, so
// a learned order can never drop a field. It is the only place a decoy row's bytes are built.
func encodeRecord(rec map[string]any, order []string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	written := 0
	seen := make(map[string]bool, len(rec))
	write := func(k string) error {
		v, ok := rec[k]
		if !ok || seen[k] || k == "" {
			return nil
		}
		seen[k] = true
		if written > 0 {
			b.WriteByte(',')
		}
		written++
		kb, err := json.Marshal(k)
		if err != nil {
			return err
		}
		b.Write(kb)
		b.WriteByte(':')
		vb, err := json.Marshal(v)
		if err != nil {
			return err
		}
		b.Write(vb)
		return nil
	}
	for _, k := range order {
		if err := write(k); err != nil {
			return nil, err
		}
	}
	rest := make([]string, 0, len(rec))
	for k := range rec {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		if err := write(k); err != nil {
			return nil, err
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// jsonKindOf returns the jsonKind byte for a decoded JSON value.
func jsonKindOf(v any) byte {
	switch x := v.(type) {
	case nil:
		return 'z'
	case bool:
		if x {
			return 't'
		}
		return 'f'
	case string:
		return '"'
	case []any:
		return '['
	case map[string]any:
		return '{'
	}
	return 'n'
}

// sessionMark returns the 8-character [A-Z2-7] suffix carried by this session's decoy rows.
func (g *Gateway) sessionMark(session string) string {
	m := hmac.New(sha256.New, g.keyer.secret)
	_, _ = m.Write([]byte("mark|" + session))
	return base32.StdEncoding.EncodeToString(m.Sum(nil))[:8]
}

// objectFields returns an object's distinct keys in first-seen order and their values. A
// duplicate key resolves to its last value, matching encoding/json.
func objectFields(n *jsonNode) ([]string, map[string]*jsonNode) {
	keys := make([]string, 0, len(n.keys))
	vals := make(map[string]*jsonNode, len(n.keys))
	for i, k := range n.keys {
		if _, ok := vals[k]; !ok {
			keys = append(keys, k)
		}
		vals[k] = n.vals[i]
	}
	return keys, vals
}

// keySpans maps each distinct decoded key to its last token's source span, so a rewrite
// copies the key bytes as written instead of re-encoding them.
func keySpans(n *jsonNode) map[string][2]int {
	spans := make(map[string][2]int, len(n.keys))
	for i, k := range n.keys {
		spans[k] = n.keySpan[i]
	}
	return spans
}

// largestJSONArray returns the largest array inside n, descending through nested objects up
// to three levels. Ties keep the first array found, matching recordHashes.
func largestJSONArray(n *jsonNode, depth int) *jsonNode {
	if n.kind == '[' {
		return n
	}
	if n.kind != '{' || depth >= 3 {
		return nil
	}
	var best *jsonNode
	for _, v := range n.vals {
		var cand *jsonNode
		switch v.kind {
		case '[':
			cand = v
		case '{':
			cand = largestJSONArray(v, depth+1)
		}
		if cand != nil && (best == nil || len(cand.vals) > len(best.vals)) {
			best = cand
		}
	}
	return best
}

// countFieldMatches reports whether the envelope has a count or total field whose integer
// value equals n: an inserted row would then contradict the field and give the decoys away.
func countFieldMatches(src []byte, env *jsonNode, n int) bool {
	keys, vals := objectFields(env)
	for _, k := range keys {
		l := strings.ToLower(k)
		if l != "count" && l != "total" && !strings.HasSuffix(l, "_count") && !strings.HasSuffix(l, "_total") {
			continue
		}
		v := vals[k]
		if v == nil || v.kind != 'n' {
			continue
		}
		if got, err := strconv.Atoi(string(src[v.start:v.end])); err == nil && got == n {
			return true
		}
	}
	return false
}

// jsonKind returns a raw JSON value's node kind: '{', '[', '"', 't', 'f', 'z' (null) or 'n'
// (number), matching jsonNode.kind.
func jsonKind(raw []byte) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	switch raw[0] {
	case '{', '[', '"', 't', 'f':
		return raw[0]
	case 'n':
		return 'z'
	default:
		return 'n'
	}
}

// parseJSONNode parses the JSON value at i and returns it with the index just past it.
func parseJSONNode(b []byte, i, depth int) (*jsonNode, int, error) {
	if depth > maxJSONDepth {
		return nil, i, errBadJSON
	}
	i = skipJSONSpace(b, i)
	if i >= len(b) {
		return nil, i, errBadJSON
	}
	start := i
	switch b[i] {
	case '{':
		n := &jsonNode{kind: '{', start: start}
		i++
		for {
			i = skipJSONSpace(b, i)
			if i >= len(b) {
				return nil, i, errBadJSON
			}
			if b[i] == '}' {
				n.end = i + 1
				return n, i + 1, nil
			}
			if b[i] != '"' {
				return nil, i, errBadJSON
			}
			key, next, err := parseJSONString(b, i)
			if err != nil {
				return nil, i, err
			}
			n.keySpan = append(n.keySpan, [2]int{i, next})
			i = skipJSONSpace(b, next)
			if i >= len(b) || b[i] != ':' {
				return nil, i, errBadJSON
			}
			val, next, err := parseJSONNode(b, i+1, depth+1)
			if err != nil {
				return nil, i, err
			}
			n.keys = append(n.keys, key)
			n.vals = append(n.vals, val)
			i = skipJSONSpace(b, next)
			if i >= len(b) {
				return nil, i, errBadJSON
			}
			switch b[i] {
			case ',':
				i++
			case '}':
				n.end = i + 1
				return n, i + 1, nil
			default:
				return nil, i, errBadJSON
			}
		}
	case '[':
		n := &jsonNode{kind: '[', start: start}
		i++
		for {
			i = skipJSONSpace(b, i)
			if i >= len(b) {
				return nil, i, errBadJSON
			}
			if b[i] == ']' {
				n.end = i + 1
				return n, i + 1, nil
			}
			val, next, err := parseJSONNode(b, i, depth+1)
			if err != nil {
				return nil, i, err
			}
			n.vals = append(n.vals, val)
			i = skipJSONSpace(b, next)
			if i >= len(b) {
				return nil, i, errBadJSON
			}
			switch b[i] {
			case ',':
				i++
			case ']':
				n.end = i + 1
				return n, i + 1, nil
			default:
				return nil, i, errBadJSON
			}
		}
	case '"':
		_, next, err := parseJSONString(b, i)
		if err != nil {
			return nil, i, err
		}
		return &jsonNode{kind: '"', start: start, end: next}, next, nil
	case 't':
		return parseLiteral(b, start, "true", 't')
	case 'f':
		return parseLiteral(b, start, "false", 'f')
	case 'n':
		return parseLiteral(b, start, "null", 'z')
	default:
		next := scanJSONNumber(b, i)
		if next == i {
			return nil, i, errBadJSON
		}
		return &jsonNode{kind: 'n', start: start, end: next}, next, nil
	}
}

// errBadJSON is returned by the JSON parser for anything it cannot read.
var errBadJSON = errors.New("invalid JSON")

// parseLiteral consumes one of the JSON literals and returns its node.
func parseLiteral(b []byte, start int, lit string, kind byte) (*jsonNode, int, error) {
	if !bytes.HasPrefix(b[start:], []byte(lit)) {
		return nil, start, errBadJSON
	}
	end := start + len(lit)
	return &jsonNode{kind: kind, start: start, end: end}, end, nil
}

// parseJSONString consumes a JSON string token and returns its decoded value.
func parseJSONString(b []byte, i int) (string, int, error) {
	j := i + 1
	for j < len(b) {
		switch b[j] {
		case '\\':
			j += 2
			continue
		case '"':
			var s string
			if err := json.Unmarshal(b[i:j+1], &s); err != nil {
				return "", i, errBadJSON
			}
			return s, j + 1, nil
		}
		j++
	}
	return "", i, errBadJSON
}

// scanJSONNumber returns the end of the JSON number starting at i, or i when the token is
// not a complete number (a bare '-' or a missing fraction or exponent digit is rejected).
func scanJSONNumber(b []byte, i int) int {
	j := i
	if j < len(b) && b[j] == '-' {
		j++
	}
	digits := j
	for j < len(b) && b[j] >= '0' && b[j] <= '9' {
		j++
	}
	if j == digits {
		return i
	}
	if j < len(b) && b[j] == '.' {
		frac := j + 1
		for frac < len(b) && b[frac] >= '0' && b[frac] <= '9' {
			frac++
		}
		if frac == j+1 {
			return i
		}
		j = frac
	}
	if j < len(b) && (b[j] == 'e' || b[j] == 'E') {
		exp := j + 1
		if exp < len(b) && (b[exp] == '+' || b[exp] == '-') {
			exp++
		}
		digits = exp
		for exp < len(b) && b[exp] >= '0' && b[exp] <= '9' {
			exp++
		}
		if exp == digits {
			return i
		}
		j = exp
	}
	return j
}

// skipJSONSpace advances past JSON whitespace.
func skipJSONSpace(b []byte, i int) int {
	for i < len(b) && isJSONSpace(b[i]) {
		i++
	}
	return i
}

// isJSONSpace reports the four bytes JSON permits between tokens.
func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
