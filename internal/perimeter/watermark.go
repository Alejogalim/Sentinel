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
		meta:    ledgerMeta{IPHash: info.ipHash, UA: info.ua, TLS: info.tlsfp, Path: info.path},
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
	if sample != nil {
		for _, d := range decoys {
			if row := g.decoyObject(sample, ctx, d); row != nil {
				rows = append(rows, row)
				served = append(served, d)
			}
		}
	}
	pos := g.decoyPositions(ctx.session, len(n.vals), len(rows))

	var b bytes.Buffer
	b.Grow(n.end - n.start)
	b.WriteByte('[')
	wrote, pi, changed := 0, 0, false
	emit := func(j int) {
		if wrote > 0 {
			b.WriteByte(',')
		}
		b.Write(rows[j])
		wrote++
		g.noteDecoyServed(ctx.info, served[j].canary, served[j].mark)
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

// decoyRow is one Maze row decoy prepared for injection.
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
	for _, d := range g.CurrentBundle().Decoys {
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

// decoyObject clones sample's shape, fills it from the decoy row's fields, and sets the
// id/sku-like string field to "<canary>-<mark>". A decoy value is used only when its JSON
// kind matches the sample's, so a typed client sees the column type it expects; any other
// field takes an empty value of the sample's kind. It returns nil when the shape has no
// id-like field, since a row that cannot carry the mark is not worth serving.
func (g *Gateway) decoyObject(sample *jsonNode, ctx *bodyOrders, d decoyRow) []byte {
	keys, vals := objectFields(sample)
	idKey := idLikeKey(keys, vals)
	if idKey == "" {
		return nil
	}
	order := keys
	if len(keys) >= minWatermarkKeys {
		order = g.orderFor(ctx, keys)
	}
	values := make(map[string]json.RawMessage, len(keys))
	for _, k := range keys {
		if raw, ok := d.fields[k]; ok && jsonKind(raw) == vals[k].kind {
			values[k] = raw
			continue
		}
		values[k] = zeroLike(vals[k])
	}
	marked, _ := json.Marshal(d.canary + "-" + d.mark)
	values[idKey] = marked

	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range order {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(values[k])
	}
	b.WriteByte('}')
	return b.Bytes()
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

// noteDecoyServed records a served decoy row: the ledger keeps the mark, and the event is
// published once per session per canary.
func (g *Gateway) noteDecoyServed(info *reqInfo, canary, mark string) {
	g.ledger.writeMark(ledgerMeta{IPHash: info.ipHash, UA: info.ua, TLS: info.tlsfp, Path: info.path}, info.id, canary, mark)
	first := false
	g.mark(info.id, func(s *session) {
		if s.canaries == nil {
			s.canaries = make(map[string]bool)
		}
		if !s.canaries[canary] {
			s.canaries[canary] = true
			first = true
		}
	})
	if first {
		g.publish(events.Event{TS: time.Now(), Session: info.id, Kind: events.KindCanaryServed,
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

// idLikeKey names the string field a decoy row's mark is written into: a SKU-like key
// first, then an ID, then a code or slug.
func idLikeKey(keys []string, vals map[string]*jsonNode) string {
	best, bestRank := "", 4
	for _, k := range keys {
		v := vals[k]
		if v == nil || v.kind != '"' {
			continue
		}
		l := strings.ToLower(k)
		rank := 4
		switch {
		case l == "sku", l == "sku_id", l == "product_sku", l == "sku_code":
			rank = 0
		case l == "id", l == "uuid", l == "guid", strings.HasSuffix(l, "_id"):
			rank = 1
		case l == "code", strings.HasSuffix(l, "_code"):
			rank = 2
		case l == "slug", strings.HasSuffix(l, "_slug"):
			rank = 3
		}
		if rank < bestRank {
			best, bestRank = k, rank
		}
	}
	return best
}

// zeroLike renders an empty value of the same JSON kind as v.
func zeroLike(v *jsonNode) json.RawMessage {
	if v == nil {
		return json.RawMessage("null")
	}
	switch v.kind {
	case '"':
		return json.RawMessage(`""`)
	case 't', 'f':
		return json.RawMessage("false")
	case '{':
		return json.RawMessage("{}")
	case '[':
		return json.RawMessage("[]")
	case 'z':
		return json.RawMessage("null")
	default:
		return json.RawMessage("0")
	}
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
