package tripwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
//
// Strong says whether the value can prove copying on its own: a record or seed
// id, or a random-looking value. A weak value (a plain number, a common word, a
// CSS or config token) is evidence that the copy is related, never proof.
// Excerpt is the bytes around the match, and SHA256 hashes the file or body it
// was found in, so a pack can quote the source without shipping it whole.
//
// Session and FirstSeen are set when the hit names exactly one session (a mark
// suffix or a served id), so a consumer does not have to re-derive the link.
type Hit struct {
	Canary    string `json:"canary"`
	Kind      string `json:"kind"`
	Mark      string `json:"mark,omitempty"`
	Where     string `json:"where"`
	Strong    bool   `json:"strong"`
	Excerpt   string `json:"excerpt,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Session   string `json:"session,omitempty"`
	FirstSeen string `json:"firstSeen,omitempty"`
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
	// Client is the Perimeter client the ledger recorded for this session:
	// the hashed address, the browser, when it was first seen and how many
	// records it took. It is the visitor behind the copy.
	Client *Client `json:"client,omitempty"`
}

// Client is one visiting client as the Perimeter ledger recorded it. The raw
// address is never kept: IPHash is what lets the gateway (and a pack) recognise
// the visitor after retention removed it.
type Client struct {
	ID        string `json:"id,omitempty"`
	IPHash    string `json:"ipHash,omitempty"`
	UALabel   string `json:"uaLabel,omitempty"`
	FirstSeen string `json:"firstSeen,omitempty"`
	Records   int    `json:"records,omitempty"`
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
	// ScannedFiles and ScannedBytes count what the decoder actually read: one
	// per body for pasted text and captured responses, one per regular file for
	// a folder walk. A clean "no hits" with zero scanned bytes means nothing was
	// looked at, and a report must not read that as "looked, found nothing".
	ScannedFiles int   `json:"scannedFiles,omitempty"`
	ScannedBytes int64 `json:"scannedBytes,omitempty"`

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
	d := decodeBody(body, "input", canaries, led)
	d.ScannedFiles, d.ScannedBytes = 1, int64(len(body))
	return d, nil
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
		// A single file is its own root, so where it was is its name rather
		// than the absolute path, which would leak the home directory into a
		// pack and a notice.
		d := decodeBody(body, filepath.Base(p), canaries, led)
		d.ScannedFiles, d.ScannedBytes = 1, int64(len(body))
		return d, nil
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
		out.ScannedFiles++
		out.ScannedBytes += int64(len(body))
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
	sha := sha256Hex(body)

	for _, c := range want {
		for _, at := range findHits(text, c.value) {
			hit := Hit{
				Canary:  c.value,
				Kind:    c.kind,
				Where:   where,
				Strong:  StrongValue(c.kind, c.value),
				Excerpt: excerptAt(text, at.pos),
				SHA256:  sha,
			}
			if at.mark != "" {
				hit.Mark = at.mark
				label := "mark " + c.value + "-" + at.mark
				sessions := orders.byMark[at.mark]
				switch {
				case len(sessions) == 1:
					hit.Session = sessions[0]
					hit.FirstSeen = orders.first[sessions[0]]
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
	observeServed(text, where, sha, orders, &out)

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
func observeServed(text, where, sha string, led ledgerView, out *Decoded) {
	if len(led.byServed) == 0 {
		return
	}
	tree := led.tree()
	for _, m := range tree.scan(text) {
		hit := Hit{
			Canary:  m.id,
			Kind:    KindRecord,
			Where:   where,
			Strong:  true, // a served record id is a whole identifier, never a coincidence
			Excerpt: excerptAt(text, m.pos),
			SHA256:  sha,
		}
		if len(m.sessions) == 1 {
			hit.Session = m.sessions[0]
			hit.FirstSeen = led.first[m.sessions[0]]
		}
		if where != "input" && m.line > 0 {
			hit.Where = fmt.Sprintf("%s:%d", where, m.line)
		}
		// A served id the caller also passed as a canary is one hit, not two: it is the same
		// string either way, and the report reads it once. The canary scan may have found it
		// first without the session binding, so the binding is folded into that hit.
		if i := hitIndex(out.Hits, hit.Canary, hit.Where); i >= 0 {
			out.Hits[i].Session = hit.Session
			out.Hits[i].FirstSeen = hit.FirstSeen
			out.Hits[i].Strong = true
		} else {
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

// servedHit is one served id found in a body: the id, the sessions it names, its line and its
// byte offset.
type servedHit struct {
	id       string
	sessions []string
	line     int
	pos      int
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
		out = append(out, servedHit{id: text[start:foundEnd], sessions: found.sessions, line: line, pos: start})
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

// hitIndex returns the index of a hit for canary at where, or -1.
func hitIndex(hits []Hit, canary, where string) int {
	for i, h := range hits {
		if h.Canary == canary && h.Where == where {
			return i
		}
	}
	return -1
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
	pos  int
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
		out = append(out, hitMark{line: 1 + strings.Count(text[:pos], "\n"), mark: markAfter(rest), pos: pos})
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
		if d.Sessions[i].Client == nil {
			d.Sessions[i].Client = led.clientOf(d.Sessions[i].Session)
		}
	}
	for i := range candidates {
		if candidates[i].FirstSeen == "" {
			candidates[i].FirstSeen = led.first[candidates[i].Session]
		}
		if candidates[i].Client == nil {
			candidates[i].Client = led.clientOf(candidates[i].Session)
		}
	}
	return Decoded{Hits: hits, Sessions: d.Sessions, Candidates: candidates, Skipped: d.Skipped,
		ScannedFiles: d.ScannedFiles, ScannedBytes: d.ScannedBytes}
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
	// clients is the Perimeter client each session came from: the hashed
	// address, the browser label and how many records it took.
	clients map[string]Client
}

// clientOf returns the client recorded for a session, or nil when the ledger
// carried no meta for it (an old line, or marks decoded without a ledger).
func (v *ledgerView) clientOf(session string) *Client {
	c, ok := v.clients[session]
	if !ok || c == (Client{}) {
		return nil
	}
	c.ID = session
	if c.FirstSeen == "" {
		c.FirstSeen = v.first[session]
	}
	return &c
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
	out := ledgerView{byMark: map[string][]string{}, byServed: map[string][]string{}, byShape: map[string][]ledgerOrder{}, first: map[string]string{}, clients: map[string]Client{}}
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
			IPHash  string   `json:"ip_hash"`
			UA      string   `json:"ua"`
			Records int      `json:"records"`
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
		// Client meta rides on the line that recorded a visit; a line without
		// it leaves what an earlier line said, so a mark line cannot wipe the
		// address hash a visit line carried.
		c := out.clients[line.Session]
		if line.IPHash != "" {
			c.IPHash = line.IPHash
		}
		if line.UA != "" {
			c.UALabel = uaLabel(line.UA)
		}
		if line.Records > c.Records {
			c.Records = line.Records
		}
		c.FirstSeen = out.first[line.Session]
		out.clients[line.Session] = c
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
	out := ledgerView{byMark: map[string][]string{}, byServed: map[string][]string{}, byShape: map[string][]ledgerOrder{}, first: map[string]string{}, clients: map[string]Client{}}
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
		for session, c := range one.clients {
			prev, ok := out.clients[session]
			if !ok {
				out.clients[session] = c
				continue
			}
			if prev.IPHash == "" {
				prev.IPHash = c.IPHash
			}
			if prev.UALabel == "" {
				prev.UALabel = c.UALabel
			}
			if c.Records > prev.Records {
				prev.Records = c.Records
			}
			if prev.FirstSeen == "" || (c.FirstSeen != "" && c.FirstSeen < prev.FirstSeen) {
				prev.FirstSeen = c.FirstSeen
			}
			out.clients[session] = prev
		}
	}
	return out, nil
}

// sha256Hex hashes one file or body, so an evidence pack can name the bytes a
// hit was found in without shipping them whole.
func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// excerptMax bounds the text a hit quotes around its match.
const excerptMax = 200

// excerptAt returns up to excerptMax characters around a match, flattened to
// one line: the source snippet a reader (or a notice) can check against the
// file itself. It never returns more than the file contains.
func excerptAt(text string, pos int) string {
	if pos < 0 || pos > len(text) || len(text) == 0 {
		return ""
	}
	const half = excerptMax / 2
	start := pos - half
	if start < 0 {
		start = 0
	}
	end := start + excerptMax
	if end > len(text) {
		end = len(text)
		start = end - excerptMax
		if start < 0 {
			start = 0
		}
	}
	// Cut on rune boundaries so a multibyte character is never split.
	for start > 0 && start < len(text) && (text[start]&0xC0) == 0x80 {
		start--
	}
	for end > 0 && end < len(text) && (text[end]&0xC0) == 0x80 {
		end--
	}
	return strings.Join(strings.Fields(text[start:end]), " ")
}

// uaLabel names the browser a user-agent string describes, without carrying the
// whole string into a report. An unknown string keeps its first product token,
// which is still a better label than nothing.
func uaLabel(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return ""
	}
	switch {
	case strings.Contains(ua, "Edg/"):
		return "Edge"
	case strings.Contains(ua, "OPR/"):
		return "Opera"
	case strings.Contains(ua, "Firefox/"):
		return "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Chromium/"):
		return "Chrome"
	case strings.Contains(ua, "Safari/"):
		return "Safari"
	case strings.Contains(ua, "curl/"):
		return "curl"
	case strings.Contains(ua, "python-requests/"):
		return "python-requests"
	case strings.Contains(ua, "node-fetch/"):
		return "node-fetch"
	}
	if i := strings.IndexByte(ua, ' '); i > 0 {
		return ua[:i]
	}
	return ua
}

// StrongValue reports whether a mark of this kind and value can prove copying
// on its own. A record or a seed is a whole identifier the app generated, so
// those kinds are strong by their kind. CSS custom properties, page tags, config
// numbers, storage keys, copy and error sentences are values ordinary apps also
// hold ("bg-blue-500", "col-md-12", "192", "jquery-3.6.0"), so they never prove
// copying whatever their shape. Every other kind must carry a generated,
// hard-to-guess part: the base32 tail Generate appends, or an id with no
// dictionary-word segment ("SF-9751-Q", "reconcileQuotaCursorV7").
func StrongValue(kind, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	switch kind {
	case KindRecord, KindSeed:
		return true
	case KindCSS, KindMeta, KindConfig, KindStorage, KindCopy, KindError:
		return false
	}
	return randomMark(value)
}

// randomMark reports whether a value carries the shape of something a generator
// chose rather than an ordinary word, class name or version token.
func randomMark(value string) bool {
	if len(value) < 8 || strings.ContainsAny(value, " \t") {
		return false
	}
	// A four-character base32 tail after a separator or a camel hump is the
	// shape Generate appends to ids.
	if hasBase32Tail(value) {
		return true
	}
	// No segment may be an ordinary lowercase word: "bg-blue-500" and
	// "jquery-3.6.0" are customer-facing names, not ids.
	letters, digits, upper, lower := 0, 0, 0, 0
	start := 0
	for i := range len(value) + 1 {
		if i < len(value) {
			c := value[i]
			switch {
			case c >= '0' && c <= '9':
				digits++
			case c >= 'a' && c <= 'z':
				letters++
				lower++
			case c >= 'A' && c <= 'Z':
				letters++
				upper++
			}
		}
		if i < len(value) && (value[i] >= 'a' && value[i] <= 'z' || value[i] >= 'A' && value[i] <= 'Z' || value[i] >= '0' && value[i] <= '9') {
			continue
		}
		if lowerSegment(value[start:i]) {
			return false
		}
		start = i + 1
	}
	// An all-uppercase id with enough digits is a record-like code; a mixed-case
	// name needs a digit too. A plain lowercase token never reaches here.
	return letters >= 3 && digits >= 4 || digits >= 1 && upper >= 2 && lower >= 2
}

// lowerSegment reports whether s is an ordinary lowercase word: two or more
// letters, all a-z. CSS words, library names and version words match it.
func lowerSegment(s string) bool {
	if len(s) < 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// hasBase32Tail reports whether value ends with Generate's "[A-Z2-7]" tail.
func hasBase32Tail(value string) bool {
	if len(value) < 5 || !isBase32Tail(value[len(value)-4:]) {
		return false
	}
	c := value[len(value)-5]
	return c == '-' || c == '_' || c == '.' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// isBase32Tail reports whether s is the "[A-Z2-7]" tail Generate appends.
func isBase32Tail(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}
