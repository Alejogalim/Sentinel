package tripwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Hit is one canary found in decoded input. Mark is the per-session suffix when
// the value was served with one (a decoy row's "<canary>-<mark>"), and Where is
// the file:line for a folder walk or "input" for pasted text.
type Hit struct {
	Canary string `json:"canary"`
	Kind   string `json:"kind"`
	Mark   string `json:"mark,omitempty"`
	Where  string `json:"where"`
}

// SessionMatch is a session the input can be tied to, with the evidence that
// does it: a mark served on a decoy row, or the key order of a record shape.
type SessionMatch struct {
	Session  string   `json:"session"`
	Evidence []string `json:"evidence"`
	// FirstSeen is the earliest ledger timestamp for this session, when the
	// ledger recorded one. It is what makes "served on Dec 6 at 14:02" a fact
	// rather than a claim.
	FirstSeen string `json:"firstSeen,omitempty"`
}

// Decoded is what Decode returns: what was found, and which session it came
// from. A hit with no session is still evidence of copying; the session is what
// makes it provable. Candidates are sessions the watermark only suggests - an
// ambiguous mark or key order - and are never asserted as fact.
type Decoded struct {
	Hits       []Hit          `json:"hits"`
	Sessions   []SessionMatch `json:"sessions"`
	Candidates []SessionMatch `json:"candidates,omitempty"`
	Skipped    []string       `json:"skipped,omitempty"`

	// servedIDs is the served ids found in this body, with the sessions they name. It is scratch for
	// the promotion rule in finish, never part of the report.
	servedIDs []servedFound
}

// maxDecodeBytes bounds one file the folder walk reads. A clone's bundle or a
// saved HAR is small; a larger file is reported rather than silently truncated.
const maxDecodeBytes = 8 << 20

// markLen is the length of the per-session suffix Perimeter appends to a decoy
// row's canary: base32 of HMAC(secret, "mark|session"), so [A-Z2-7].
const markLen = 8

// minOrderKeys is the smallest record object whose key order the ledger records.
// Below it the factorial is small enough that a coincidental order says nothing.
const minOrderKeys = 6

// Decode scans input - pasted text, a JSON body, a HAR archive, or a folder -
// for canary values and for the watermarks that name a session.
//
// canaries are the values to look for. ledger is the Perimeter watermark ledger
// (JSONL); without one, marks and key orders cannot be attributed, and the hits
// stand alone.
func Decode(input io.Reader, canaries []string, ledger string) (Decoded, error) {
	return DecodeLedgers(input, canaries, []string{ledger})
}

// DecodeLedgers is Decode against every ledger in ledgers: the local gateway's
// and the copy synced from each remote target. Marks and key orders from all of
// them name sessions the same way, so a copy served by a remote gateway is not
// given a clean bill of health by only reading the local file.
func DecodeLedgers(input io.Reader, canaries, ledgers []string) (Decoded, error) {
	if input == nil {
		return Decoded{}, errors.New("tripwire: no input to decode")
	}
	body, err := readCapped(input, "input")
	if err != nil {
		return Decoded{}, err
	}
	led, err := readLedgers(ledgers)
	if err != nil {
		return Decoded{}, err
	}
	return decodeBody(body, "input", canaries, led), nil
}

// readCapped reads one body, refusing rather than truncating it when it is
// larger than maxDecodeBytes. A silently short read would turn a large HAR into
// a clean "no hits", which is the one answer a decoder must never invent.
func readCapped(input io.Reader, where string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(input, maxDecodeBytes+1))
	if err != nil {
		return nil, fmt.Errorf("tripwire: read %s: %w", where, err)
	}
	if len(body) > maxDecodeBytes {
		return nil, fmt.Errorf("tripwire: %s is larger than %d MiB; save the response bodies or split the input", where, maxDecodeBytes>>20)
	}
	return body, nil
}

// DecodePath decodes a file or a directory. A directory is walked for text and
// JSON files, skipping build output and dependencies: a clone's dist/ is where
// the marks ended up, so it is included, while node_modules is not ours to
// proof-read.
func DecodePath(p string, canaries []string, ledger string) (Decoded, error) {
	return DecodePathLedgers(p, canaries, []string{ledger})
}

// DecodePathLedgers is DecodePath against every ledger, so a folder copied from a
// remote Perimeter target still names its session.
func DecodePathLedgers(p string, canaries, ledgers []string) (Decoded, error) {
	st, err := os.Stat(p)
	if err != nil {
		return Decoded{}, fmt.Errorf("tripwire: %s: %w", p, err)
	}
	if !st.IsDir() {
		f, err := os.Open(p)
		if err != nil {
			return Decoded{}, fmt.Errorf("tripwire: %s: %w", p, err)
		}
		defer f.Close()
		body, err := readCapped(f, p)
		if err != nil {
			return Decoded{}, err
		}
		led, err := readLedgers(ledgers)
		if err != nil {
			return Decoded{}, err
		}
		return decodeBody(body, p, canaries, led), nil
	}

	led, err := readLedgers(ledgers)
	if err != nil {
		return Decoded{}, err
	}
	var out Decoded
	err = filepath.WalkDir(p, func(fp string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if fp != p && skipDecodeDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(p, fp)
		rel = filepath.ToSlash(rel)
		if relErr != nil {
			rel = fp
		}
		// Only regular files are read. A folder handed to us by a suspect may
		// hold a FIFO, a device node or a symlink to /dev/zero, and os.ReadFile
		// on one of those never ends.
		if !d.Type().IsRegular() {
			out.Skipped = append(out.Skipped, rel)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			out.Skipped = append(out.Skipped, rel)
			return nil
		}
		if info.Size() > maxDecodeBytes {
			// A huge file is named, not silently treated as clean: a clone's
			// bundle that is skipped would otherwise decode to "no hits".
			out.Skipped = append(out.Skipped, rel)
			return nil
		}
		body, err := os.ReadFile(fp)
		if err != nil {
			out.Skipped = append(out.Skipped, rel)
			return nil
		}
		if isBinary(body) {
			return nil
		}
		got := decodeBody(body, rel, canaries, led)
		out.Hits = append(out.Hits, got.Hits...)
		out.Sessions = mergeSessions(out.Sessions, got.Sessions)
		out.Candidates = mergeSessions(out.Candidates, got.Candidates)
		return nil
	})
	if err != nil {
		return Decoded{}, fmt.Errorf("tripwire: walk %s: %w", p, err)
	}
	return finish(out, led), nil
}

// skipDecodeDir names folders a folder walk does not read. Build output is
// included on purpose - a clone's dist/ is where the marks ended up - while
// dependencies and VCS metadata are not ours to proof-read.
func skipDecodeDir(name string) bool {
	switch name {
	case "node_modules", ".git", "vendor":
		return true
	}
	return false
}

// isBinary reports a file with a NUL byte in its first block, which no JSON,
// HAR or text body we care about has.
func isBinary(b []byte) bool {
	if len(b) > 512 {
		b = b[:512]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// decodeBody is the per-body scan: canary strings first, then session evidence.
func decodeBody(body []byte, where string, canaries []string, orders ledgerView) Decoded {
	want := normaliseCanaries(canaries)
	out := Decoded{}
	text := string(body)

	for _, c := range want {
		for _, at := range findHits(text, c.value) {
			hit := Hit{Canary: c.value, Kind: c.kind, Where: where}
			if at.mark != "" {
				hit.Mark = at.mark
				label := "mark " + c.value + "-" + at.mark
				sessions := orders.byMark[at.mark]
				switch {
				case len(sessions) == 1:
					out.Sessions = mergeSessions(out.Sessions, []SessionMatch{{
						Session: sessions[0], Evidence: []string{label},
					}})
				case len(sessions) > 1: // ambiguous: report candidates, never a guessed session
					label += " (ambiguous: " + strings.Join(sessions, ", ") + ")"
					for _, s := range sessions {
						out.Candidates = mergeSessions(out.Candidates, []SessionMatch{{
							Session: s, Evidence: []string{label},
						}})
					}
				}
			}
			if where != "input" && at.line > 0 {
				hit.Where = fmt.Sprintf("%s:%d", where, at.line)
			}
			out.Hits = append(out.Hits, hit)
		}
	}

	// Served-id evidence: a decoy data row carries its session in the row's own id, in the app's
	// id format. A clone that keeps the row - which it has to, to show the catalogue - keeps the
	// id, and that names the session that was served it.
	observeServed(text, where, orders, &out)

	// Key order evidence: every JSON object with a shape the ledger knows.
	if len(orders.byShape) > 0 {
		observeKeyOrder(body, orders, &out)
	}
	return finish(out, orders)
}

// wanted is one canary prepared for matching.
type wanted struct {
	value string
	kind  string
}

// normaliseCanaries drops blanks and de-duplicates, keeping the first kind seen
// for a value.
func normaliseCanaries(canaries []string) []wanted {
	seen := map[string]bool{}
	out := make([]wanted, 0, len(canaries))
	for _, raw := range canaries {
		c := strings.TrimSpace(raw)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, wanted{value: c, kind: kindOf(c)})
	}
	return out
}

// kindOf infers a canary's shape from the value itself, so a decoder given bare
// strings still labels its hits.
func kindOf(v string) string {
	switch {
	case strings.HasPrefix(v, "SKU "):
		return KindSKU
	case strings.HasPrefix(v, "--"):
		return KindCSS
	case strings.HasPrefix(v, "/"):
		return KindEndpoint
	case strings.ContainsAny(v, "-0123456789") && !strings.ContainsAny(v, "/.") && looksLikeSKU(v):
		return KindSKU
	case looksLikeStorageKey(v):
		return KindStorage
	case looksLikeVersion(v):
		return KindConfig
	case looksLikeSeedID(v):
		return KindSeed
	case strings.Contains(v, " "):
		// A sentence: the copy and error kinds, which the decoder tells apart by
		// the code token an error carries and copy does not.
		if errorCodeRe.MatchString(v) {
			return KindError
		}
		return KindCopy
	case v != "" && v[0] >= 'a' && v[0] <= 'z':
		return KindFunction
	default:
		return KindField
	}
}

// errorCodeRe matches the code token an error sentence carries.
var errorCodeRe = regexp.MustCompile(`(?i)\(?\bcode\s+[0-9]{3,}\b`)

// looksLikeSeedID matches "<word>-<word>-<digits>-<TAIL>", the seed kind's shape:
// a lowercase kebab id ending in the four-character base32 tail.
func looksLikeSeedID(v string) bool {
	if v == "" || v[0] < 'a' || v[0] > 'z' || strings.ContainsAny(v, " /.") {
		return false
	}
	parts := strings.Split(v, "-")
	if len(parts) < 4 {
		return false
	}
	tail := parts[len(parts)-1]
	if len(tail) != 4 {
		return false
	}
	for _, r := range tail {
		if !((r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7')) {
			return false
		}
	}
	for _, p := range parts[:len(parts)-2] {
		if p == "" || p[0] < 'a' || p[0] > 'z' {
			return false
		}
	}
	return true
}

// looksLikeStorageKey matches "<slug>.<word>.v<N>", the storage kind's shape.
func looksLikeStorageKey(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	return strings.HasPrefix(parts[2], "v") && len(parts[2]) > 1 && !strings.ContainsAny(v, " /")
}

// looksLikeVersion matches "1.2.3-TAIL", the config kind's shape.
func looksLikeVersion(v string) bool {
	parts := strings.SplitN(v, "-", 2)
	if len(parts) != 2 {
		return false
	}
	dots := strings.Split(parts[0], ".")
	if len(dots) != 3 {
		return false
	}
	for _, d := range dots {
		if d == "" {
			return false
		}
		for _, r := range d {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return len(parts[1]) == 4
}

// looksLikeSKU matches the "<PFX>-<digits>-<letter>" shape Generate emits.
func looksLikeSKU(v string) bool {
	parts := strings.Split(v, "-")
	if len(parts) != 3 {
		return false
	}
	if len(parts[0]) < 2 || len(parts[2]) != 1 {
		return false
	}
	for _, r := range parts[1] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// observeServed finds the served ids of decoy rows in text and attributes each one to the session
// the ledger recorded it for. A served id is an ordinary-looking id in the app's own format, so the
// match has to stand alone as a whole identifier: "AD-10222-L" is a hit, "AD-10222-LX" is a
// different id. An id the ledger recorded for two sessions names both as candidates, never one as
// fact.
//
// The ids are held in one trie and the text is walked once, so a clone of many files costs one pass
// per file rather than one pass per id the ledger ever wrote.
func observeServed(text, where string, led ledgerView, out *Decoded) {
	if len(led.byServed) == 0 {
		return
	}
	tree := led.tree()
	for _, m := range tree.scan(text) {
		hit := Hit{Canary: m.id, Kind: KindRecord, Where: where}
		if where != "input" && m.line > 0 {
			hit.Where = fmt.Sprintf("%s:%d", where, m.line)
		}
		// A served id the caller also passed as a canary is one hit, not two: it is the same
		// string either way, and the report reads it once.
		if !hasHit(out.Hits, hit.Canary, hit.Where) {
			out.Hits = append(out.Hits, hit)
		}
		// One row id on its own is a candidate, never a fact: it looks like every other id in the
		// catalogue, so one occurrence is a coincidence a real catalogue id also produces. The
		// session is promoted by finish once two of its distinct ids are found, or by the
		// "<canary>-<MARK8>" form, which no real value carries.
		label := "served id " + m.id
		if len(m.sessions) > 1 {
			label += " (ambiguous: " + strings.Join(m.sessions, ", ") + ")"
		}
		for _, session := range m.sessions {
			out.Candidates = mergeSessions(out.Candidates, []SessionMatch{{
				Session: session, Evidence: []string{label},
			}})
		}
		out.servedIDs = append(out.servedIDs, servedFound{id: m.id, sessions: m.sessions})
	}
}

// servedTree is a byte trie of the served ids a ledger holds, so one pass over a body finds every
// one of them.
type servedTree struct {
	next     map[byte]*servedTree
	sessions []string // set at a node that ends an id
}

// servedHit is one served id found in a body: the id, the sessions it names, and its line.
type servedHit struct {
	id       string
	sessions []string
	line     int
}

// newServedTree builds the trie of ids. Empty ids are dropped: a blank served value names nothing.
func newServedTree(byServed map[string][]string) *servedTree {
	root := &servedTree{}
	for id, sessions := range byServed {
		if id == "" {
			continue
		}
		node := root
		for i := 0; i < len(id); i++ {
			if node.next == nil {
				node.next = make(map[byte]*servedTree, 4)
			}
			child := node.next[id[i]]
			if child == nil {
				child = &servedTree{}
				node.next[id[i]] = child
			}
			node = child
		}
		node.sessions = sessions
	}
	return root
}

// scan returns every served id in text as a whole identifier, in text order.
func (t *servedTree) scan(text string) []servedHit {
	var out []servedHit
	line := 1
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			line++
			continue
		}
		node := t
		start := i
		// Every terminal on the path is remembered, longest first, so a match that fails the
		// boundary check falls back to a shorter id the text may really carry ("AB12" inside
		// "AB12-3", when "AB12-3" is glued to a following word but "AB12" is not).
		var terminals []*servedTree
		var ends []int
		for j := i; j < len(text); j++ {
			child := node.next[text[j]]
			if child == nil {
				break
			}
			node = child
			if len(node.sessions) > 0 {
				terminals = append(terminals, node)
				ends = append(ends, j+1)
			}
		}
		foundEnd, found := 0, (*servedTree)(nil)
		if start > 0 && isIdentRune(rune(text[start-1])) {
			continue
		}
		for k := len(terminals) - 1; k >= 0; k-- {
			if ends[k] < len(text) && isIdentRune(rune(text[ends[k]])) {
				continue
			}
			found, foundEnd = terminals[k], ends[k]
			break
		}
		if found == nil {
			continue
		}
		out = append(out, servedHit{id: text[start:foundEnd], sessions: found.sessions, line: line})
		// Skip past the match so a body holding the id once is one hit, and the line count stays
		// right for the bytes that were skipped.
		for k := i; k < foundEnd; k++ {
			if text[k] == '\n' {
				line++
			}
		}
		i = foundEnd - 1
	}
	return out
}

// hasHit reports whether a hit for canary at where is already recorded.
func hasHit(hits []Hit, canary, where string) bool {
	for _, h := range hits {
		if h.Canary == canary && h.Where == where {
			return true
		}
	}
	return false
}

// findServed returns the 1-based line numbers at which id occurs as a whole identifier. A longer
// id that merely contains it is not a hit: the id has to stand alone, which is the same rule a
// canary match follows.
func findServed(text, id string) []int {
	var out []int
	at := 0
	for {
		i := strings.Index(text[at:], id)
		if i < 0 {
			return out
		}
		pos := at + i
		at = pos + len(id)
		if pos > 0 && isIdentRune(rune(text[pos-1])) {
			continue
		}
		if at < len(text) && isIdentRune(rune(text[at])) {
			continue
		}
		out = append(out, 1+strings.Count(text[:pos], "\n"))
	}
}

// hitMark is where one canary occurred and what suffix travelled with it.
type hitMark struct {
	line int
	mark string
}

// findHits locates every occurrence of value in text. An occurrence directly
// followed by "-MARK8" (the decoy row suffix) reports the mark too.
func findHits(text, value string) []hitMark {
	var out []hitMark
	at := 0
	for {
		i := strings.Index(text[at:], value)
		if i < 0 {
			return out
		}
		pos := at + i
		at = pos + len(value)
		// A longer identifier that merely contains this one is not a hit: the
		// mark has to stand alone.
		if pos > 0 && isIdentRune(rune(text[pos-1])) {
			continue
		}
		rest := text[at:]
		if len(rest) > 0 && isIdentRune(rune(rest[0])) {
			continue
		}
		out = append(out, hitMark{line: 1 + strings.Count(text[:pos], "\n"), mark: markAfter(rest)})
	}
}

// markAfter reads a "-MARK" suffix, where MARK is the 8-character base32 tail
// Perimeter appends to a decoy row's canary: "<canary>-<MARK8>".
func markAfter(rest string) string {
	if len(rest) < markLen+1 || rest[0] != '-' {
		return ""
	}
	for i := 1; i <= markLen; i++ {
		c := rest[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= '2' && c <= '7') {
			return ""
		}
	}
	if len(rest) > markLen+1 && isIdentRune(rune(rest[markLen+1])) {
		return ""
	}
	return rest[1 : markLen+1]
}

func isIdentRune(r rune) bool {
	return r == '_' || (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z')
}

// mergeSessions unions two session lists, merging evidence for the same id.
func mergeSessions(a, b []SessionMatch) []SessionMatch {
	index := map[string]int{}
	for i, s := range a {
		index[s.Session] = i
	}
	for _, s := range b {
		if i, ok := index[s.Session]; ok {
			for _, e := range s.Evidence {
				a[i].Evidence = appendUnique(a[i].Evidence, e)
			}
			continue
		}
		index[s.Session] = len(a)
		a = append(a, s)
	}
	return a
}

// finish de-duplicates hits and sorts everything, so two runs over the same
// input print the same report. A session named by a mark is asserted, so it is
// not also left among the candidates.
func finish(d Decoded, led ledgerView) Decoded {
	seen := map[string]bool{}
	hits := make([]Hit, 0, len(d.Hits))
	for _, h := range d.Hits {
		key := h.Canary + "\x00" + h.Mark + "\x00" + h.Where
		if seen[key] {
			continue
		}
		seen[key] = true
		hits = append(hits, h)
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Where != hits[j].Where {
			return hits[i].Where < hits[j].Where
		}
		return hits[i].Canary < hits[j].Canary
	})
	sort.SliceStable(d.Sessions, func(i, j int) bool { return d.Sessions[i].Session < d.Sessions[j].Session })

	// A session whose served ids are two distinct values in the body is asserted, not suggested:
	// one id looks like any other in the catalogue, two cannot both be a coincidence. A session
	// already asserted by the "<canary>-<MARK8>" form is untouched.
	d.Sessions = promoteServed(d.Sessions, d.servedIDs, led)

	asserted := make(map[string]bool, len(d.Sessions))
	for _, s := range d.Sessions {
		asserted[s.Session] = true
	}
	candidates := d.Candidates[:0]
	for _, s := range d.Candidates {
		if !asserted[s.Session] {
			candidates = append(candidates, s)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].Session < candidates[j].Session })
	sort.Strings(d.Skipped)

	if hits == nil {
		hits = []Hit{}
	}
	if d.Sessions == nil {
		d.Sessions = []SessionMatch{}
	}
	for i := range d.Sessions {
		if d.Sessions[i].FirstSeen == "" {
			d.Sessions[i].FirstSeen = led.first[d.Sessions[i].Session]
		}
	}
	for i := range candidates {
		if candidates[i].FirstSeen == "" {
			candidates[i].FirstSeen = led.first[candidates[i].Session]
		}
	}
	return Decoded{Hits: hits, Sessions: d.Sessions, Candidates: candidates, Skipped: d.Skipped}
}

// promoteServed moves a candidate session to asserted when the body holds two or more distinct
// served ids the ledger recorded for it. One id is left as a candidate: a real catalogue id is
// shaped like a served one, so a single match is exactly the coincidence the reader has to weigh.
func promoteServed(sessions []SessionMatch, found []servedFound, led ledgerView) []SessionMatch {
	if len(found) == 0 {
		return sessions
	}
	ids := make(map[string]map[string]bool, 4)
	for _, f := range found {
		for _, session := range f.sessions {
			if ids[session] == nil {
				ids[session] = make(map[string]bool, 2)
			}
			ids[session][f.id] = true
		}
	}
	for session, set := range ids {
		if len(set) < 2 {
			continue
		}
		list := make([]string, 0, len(set))
		for id := range set {
			list = append(list, id)
		}
		sort.Strings(list)
		label := "served ids " + strings.Join(list, ", ")
		sessions = mergeSessions(sessions, []SessionMatch{{Session: session, Evidence: []string{label}}})
	}
	return sessions
}

// ledgerView is the parsed watermark ledger: the sessions each mark names, and
// the key order each session used for a record shape.
type ledgerView struct {
	byMark   map[string][]string // mark -> sessions that served it
	byServed map[string][]string // served id -> sessions that were served it
	served   *servedTree         // byServed as one trie, built once per ledger
	byShape  map[string][]ledgerOrder
	// first is the earliest timestamp the ledger carries for a session, so a
	// report can say when the visiting agent was first seen.
	first map[string]string
}

// tree returns the served ids as a trie, building it once per ledger: a folder walk scans many
// files, and the trie is the same for all of them.
func (v *ledgerView) tree() *servedTree {
	if v.served == nil {
		v.served = newServedTree(v.byServed)
	}
	return v.served
}

// servedFound is one served id found in a body, with the sessions the ledger recorded it for. It is
// what decides whether a session is promoted from candidate to fact: one id can be a coincidence, a
// second distinct id cannot.
type servedFound struct {
	id       string
	sessions []string
}

// ledgerOrder is one "order" line: which session emitted which order.
type ledgerOrder struct {
	session string
	order   []string
}

// readLedger parses the JSONL ledger. A missing file is not an error: a machine
// that never served a flagged session has no watermarks to attribute.
func readLedger(path string) (ledgerView, error) {
	out := ledgerView{byMark: map[string][]string{}, byServed: map[string][]string{}, byShape: map[string][]ledgerOrder{}, first: map[string]string{}}
	if strings.TrimSpace(path) == "" {
		return out, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, fmt.Errorf("tripwire: ledger: %w", err)
	}
	for _, raw := range bytes.Split(body, []byte("\n")) {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var line struct {
			TS      string   `json:"ts"`
			Session string   `json:"session"`
			Type    string   `json:"type"`
			Shape   string   `json:"shape"`
			Order   []string `json:"order"`
			Mark    string   `json:"mark"`
			Served  string   `json:"served"`
		}
		if json.Unmarshal(raw, &line) != nil || line.Session == "" {
			continue
		}
		// The ledger is append-only, but a clock that stepped back or a file
		// written out of order must not make "first seen" later than a visit
		// the ledger already holds.
		if ts := strings.TrimSpace(line.TS); ts != "" {
			if prev, ok := out.first[line.Session]; !ok || ts < prev {
				out.first[line.Session] = ts
			}
		}
		switch line.Type {
		case "mark":
			if line.Mark != "" {
				out.byMark[line.Mark] = appendUnique(out.byMark[line.Mark], line.Session)
			}
			if line.Served != "" {
				out.byServed[line.Served] = appendUnique(out.byServed[line.Served], line.Session)
			}
		case "order":
			if line.Shape != "" && len(line.Order) >= minOrderKeys {
				out.byShape[line.Shape] = appendUniqueOrder(out.byShape[line.Shape], ledgerOrder{session: line.Session, order: line.Order})
			}
		}
	}
	return out, nil
}

// appendUniqueOrder keeps one order per session per shape, since the ledger
// writes each once but a hand-edited or appended file may repeat it.
func appendUniqueOrder(xs []ledgerOrder, o ledgerOrder) []ledgerOrder {
	for _, x := range xs {
		if x.session == o.session {
			return xs
		}
	}
	return append(xs, o)
}

// readLedgers merges several ledgers into one view. One gateway per server means
// one ledger per server, and a session can only appear in the file that served
// it, so a union by mark, served id and shape is exact.
func readLedgers(paths []string) (ledgerView, error) {
	out := ledgerView{byMark: map[string][]string{}, byServed: map[string][]string{}, byShape: map[string][]ledgerOrder{}, first: map[string]string{}}
	for _, path := range paths {
		one, err := readLedger(path)
		if err != nil {
			return out, err
		}
		for mark, sessions := range one.byMark {
			for _, s := range sessions {
				out.byMark[mark] = appendUnique(out.byMark[mark], s)
			}
		}
		for served, sessions := range one.byServed {
			for _, s := range sessions {
				out.byServed[served] = appendUnique(out.byServed[served], s)
			}
		}
		for shape, orders := range one.byShape {
			for _, o := range orders {
				out.byShape[shape] = appendUniqueOrder(out.byShape[shape], o)
			}
		}
		for session, ts := range one.first {
			if prev, ok := out.first[session]; !ok || ts < prev {
				out.first[session] = ts
			}
		}
	}
	return out, nil
}
