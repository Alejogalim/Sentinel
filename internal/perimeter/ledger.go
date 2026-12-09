package perimeter

import (
	"bufio"
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// maxLedgerSeen bounds the in-memory record of what was already written; the least
	// recently used key is evicted first, so a long-running process stays bounded.
	maxLedgerSeen = 100_000
	// ledgerOpenBackoff is how long a failed open or write is remembered before another
	// attempt, so an unwritable ledger is not retried on every record.
	ledgerOpenBackoff = 30 * time.Second
	// ledgerReplayBatch is how many replayed keys are merged per lock acquisition.
	ledgerReplayBatch = 1024
)

// DefaultTripwireLedger is the watermark ledger's default path.
func DefaultTripwireLedger() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "sentinel", "tripwire-ledger.jsonl")
}

// ledgerMeta is what the response path knows about the client that caused a
// rewrite: who asked, from where, and what came back. It travels with every
// ledger line so a mark can be tied to an address instead of only to an
// anonymous session id, which is what makes attribution a claim about a client
// and not just about a cookie.
type ledgerMeta struct {
	// IP is only for lines written before retention existed. New lines carry
	// IPHash: the ledger is append-only, so it must never contain an address that
	// a 30-day policy would later have to rewrite.
	IP      string
	IPHash  string
	UA      string
	Path    string
	BodySHA string
	Status  int
	Records int
}

// ledgerLine is one JSONL entry. A "mark" line records the per-session suffix served on a
// decoy row; an "order" line records the key order used for one record shape; a "served"
// line records one data response's final bytes, so "this client received these bytes at
// this time" is a fact rather than an inference from the other two.
//
// Prev chains every line to the one before it: altering or removing a line breaks the
// chain from that point onwards, which is what lets the evidence pack say the file was
// not edited after the fact. It is not a signature — the pack's own signature and the
// witness timestamp are what stop someone replacing the whole file.
type ledgerLine struct {
	TS      string   `json:"ts"`
	Session string   `json:"session"`
	Type    string   `json:"type"`
	Shape   string   `json:"shape,omitempty"`
	Order   []string `json:"order,omitempty"`
	Mark    string   `json:"mark,omitempty"`
	Canary  string   `json:"canary,omitempty"`
	// Served is the exact identity value a decoy row carried for this session: the id in the
	// app's own format, with the session's bits inside it. It is the value a clone's text
	// contains, so it is what attribution matches; Mark stays for older lines and for the
	// "<canary>-<MARK8>" form a decoy page and an honest-file reference still use.
	Served  string `json:"served,omitempty"`
	IP      string `json:"ip,omitempty"` // legacy lines only; see ledgerMeta
	IPHash  string `json:"ip_hash,omitempty"`
	UA      string `json:"ua,omitempty"`
	Path    string `json:"path,omitempty"`
	Status  int    `json:"status,omitempty"`
	BodySHA string `json:"body_sha,omitempty"`
	Records int    `json:"records,omitempty"`
	Prev    string `json:"prev,omitempty"`
}

// markLedger appends watermark evidence to a JSONL file, once per session per entry. Writes
// are best-effort: an unwritable ledger is logged (at most once per backoff) and never fails
// the response. The file is opened on the first write so a process that serves no data
// creates nothing; its replay is parsed outside the lock and merged in batches, so a restart
// does not duplicate entries and holding the lock never costs a read per record.
type markLedger struct {
	path   string
	mu     sync.Mutex
	openMu sync.Mutex
	f      *os.File
	retry  time.Time
	seen   map[string]*list.Element
	lru    *list.List
	// lastHash is the chain head: the SHA-256 of the last line written. It is
	// adopted from the file on open, so a restart continues the chain instead of
	// starting a second one that would look like tampering.
	lastHash string
}

// newMarkLedger returns a ledger for path, or nil when path is empty (tripwire disabled).
func newMarkLedger(path string) *markLedger {
	if path == "" {
		return nil
	}
	return &markLedger{path: path, seen: make(map[string]*list.Element), lru: list.New()}
}

// tail returns up to limit raw ledger lines from line index from, the index the
// next call should ask from, the file's total line count, and whether the file
// shrank below from (it was replaced or truncated), in which case the lines are
// the file's first limit lines and the caller must restart its sync from 0.
// A missing ledger answers empty rather than as an error: a gateway with no
// evidence written yet has an empty tail, not a broken one.
//
// The file is read with a bufio.Reader, so one long line (a large served body's
// evidence) is not a permanent read error the way a Scanner's token limit was.
func (l *markLedger) tail(from, limit int) (lines []string, next, total int, reset bool, err error) {
	if l == nil || l.path == "" {
		return nil, 0, 0, false, nil
	}
	if from < 0 {
		from = 0
	}
	f, err := os.Open(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, 0, false, nil
		}
		return nil, 0, 0, false, err
	}
	defer f.Close()
	lines, total, err = readLedgerLines(f, from, limit)
	if err != nil {
		return nil, 0, 0, false, err
	}
	if from > total {
		// The desktop synced farther than this file now holds: the gateway's
		// ledger was replaced or truncated. Give it the file from the start and
		// say so, so it truncates its copy instead of skipping the new lines.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, 0, 0, false, err
		}
		lines, _, err = readLedgerLines(f, 0, limit)
		if err != nil {
			return nil, 0, 0, false, err
		}
		return lines, len(lines), total, true, nil
	}
	return lines, from + len(lines), total, false, nil
}

// readLedgerLines scans r once and returns the raw lines starting at line index
// from, up to limit, plus the file's total line count.
func readLedgerLines(r io.Reader, from, limit int) ([]string, int, error) {
	br := bufio.NewReader(r)
	var lines []string
	total := 0
	for {
		raw, err := br.ReadString('\n')
		if len(raw) > 0 {
			raw = strings.TrimSuffix(raw, "\n")
			if total >= from && len(lines) < limit {
				lines = append(lines, raw)
			}
			total++
		}
		if err == io.EOF {
			return lines, total, nil
		}
		if err != nil {
			return nil, 0, err
		}
	}
}

// writeOrder records the key order for session and shape, once.
func (l *markLedger) writeOrder(meta ledgerMeta, session, shape string, order []string) {
	if l == nil {
		return
	}
	l.writeOnce("order|"+session+"|"+shape, &ledgerLine{
		TS: time.Now().UTC().Format(time.RFC3339Nano), Session: session, Type: "order", Shape: shape, Order: order,
		IPHash: meta.IPHash, UA: meta.UA, Path: meta.Path,
	})
}

// writeMark records the mark a decoy row carried for session and canary, once.
//
// served is the exact identity value the row carried, when the row had one: a data row's id in the
// app's own format. It is additive - a decoy page or an honest-file reference passes "" and keeps
// the "<canary>-<mark>" form, and a ledger written before this field existed still decodes.
func (l *markLedger) writeMark(meta ledgerMeta, session, canary, mark, served string) {
	if l == nil {
		return
	}
	// A row's served id is part of the key: a session served two different record shapes carries
	// two different ids, and dropping the second would lose the evidence for it. A page or a
	// reference line has no served id, so its key is unchanged.
	l.writeOnce("mark|"+session+"|"+canary+"|"+served, &ledgerLine{
		TS: time.Now().UTC().Format(time.RFC3339Nano), Session: session, Type: "mark", Mark: mark, Canary: canary,
		Served: served, IPHash: meta.IPHash, UA: meta.UA, Path: meta.Path,
	})
}

// writeServed records one data response that reached a client: the path, the
// status, the number of distinct records, and the SHA-256 of the exact bytes
// served. It is the line an evidence pack quotes, because it is the only one
// that says "these bytes left the server" rather than "these bytes were built".
//
// Identical bodies to the same session are recorded once: a client that pages
// the same response ten times copied it once.
func (l *markLedger) writeServed(meta ledgerMeta, session string) {
	if l == nil || meta.BodySHA == "" {
		return
	}
	l.writeOnce("served|"+session+"|"+meta.BodySHA, &ledgerLine{
		TS: time.Now().UTC().Format(time.RFC3339Nano), Session: session, Type: "served",
		IPHash: meta.IPHash, UA: meta.UA, Path: meta.Path, Status: meta.Status,
		BodySHA: meta.BodySHA, Records: meta.Records,
	})
}

// writeOnce appends line unless key was already written, logging any error. A failed open or
// write is retried after ledgerOpenBackoff rather than once per record.
func (l *markLedger) writeOnce(key string, line *ledgerLine) {
	l.mu.Lock()
	if el, ok := l.seen[key]; ok {
		l.lru.MoveToFront(el)
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()
	if !l.ready() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.seen[key]; ok {
		l.lru.MoveToFront(el)
		return
	}
	if l.f == nil {
		return // another writer's failure closed it; the next call reopens
	}
	if err := l.appendLocked(line); err != nil {
		l.failLocked(err)
		return
	}
	l.rememberLocked(key)
}

// ready reports whether the ledger is open, opening and replaying it when it is not. An
// attempt that fails is remembered for ledgerOpenBackoff so a burst of records does not
// repeat directory creation and a full replay for each of them.
func (l *markLedger) ready() bool {
	l.openMu.Lock()
	defer l.openMu.Unlock()
	l.mu.Lock()
	if l.f != nil {
		l.mu.Unlock()
		return true
	}
	now := time.Now()
	if now.Before(l.retry) {
		l.mu.Unlock()
		return false
	}
	l.mu.Unlock()
	if err := l.open(); err != nil {
		log.Printf("perimeter: tripwire ledger: %v (next attempt in %s)", err, ledgerOpenBackoff)
		l.mu.Lock()
		l.retry = now.Add(ledgerOpenBackoff)
		l.mu.Unlock()
		return false
	}
	return true
}

// appendLocked writes one JSON line to the open file and advances the chain. The caller
// holds l.mu.
func (l *markLedger) appendLocked(line *ledgerLine) error {
	line.Prev = l.lastHash
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if _, err = l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	l.lastHash = ledgerHash(b)
	return nil
}

// ledgerHash is SHA-256 over one marshalled line, without its newline. It is the
// chain link: the next line's Prev must equal it.
func ledgerHash(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// failLocked closes the file after a write error and delays the next open, so a full disk is
// not hit with a write and a log line per record. The caller holds l.mu.
func (l *markLedger) failLocked(err error) {
	log.Printf("perimeter: tripwire ledger: %v (next attempt in %s)", err, ledgerOpenBackoff)
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
	l.retry = time.Now().Add(ledgerOpenBackoff)
}

// rememberLocked records key as written, evicting the least recently used key past the cap.
// The caller holds l.mu.
func (l *markLedger) rememberLocked(key string) {
	if el, ok := l.seen[key]; ok {
		l.lru.MoveToFront(el)
		return
	}
	l.seen[key] = l.lru.PushFront(key)
	if l.lru.Len() > maxLedgerSeen {
		if el := l.lru.Back(); el != nil {
			delete(l.seen, el.Value.(string))
			l.lru.Remove(el)
		}
	}
}

// open creates the ledger's directory, replays the existing file into the seen set, then
// opens it for appending. The file is parsed without l.mu; the keys are merged in batches.
func (l *markLedger) open() error {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return err
	}
	b, err := os.ReadFile(l.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	keys := make([]string, 0, ledgerReplayBatch)
	last := ""
	flush := func() {
		l.mu.Lock()
		for _, k := range keys {
			l.rememberLocked(k)
		}
		l.mu.Unlock()
		keys = keys[:0]
	}
	for _, raw := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var prev ledgerLine
		if json.Unmarshal(raw, &prev) != nil {
			continue
		}
		// The chain head is the last line that parsed, whether or not it was
		// written by this build: an older file has no Prev, and continuing from
		// its hash is correct — that line simply starts a legacy segment.
		last = ledgerHash(raw)
		switch prev.Type {
		case "order":
			keys = append(keys, "order|"+prev.Session+"|"+prev.Shape)
		case "mark":
			keys = append(keys, "mark|"+prev.Session+"|"+prev.Canary)
		case "served":
			keys = append(keys, "served|"+prev.Session+"|"+prev.BodySHA)
		}
		if len(keys) == ledgerReplayBatch {
			flush()
		}
	}
	flush()
	l.mu.Lock()
	l.f = f
	l.lastHash = last
	l.mu.Unlock()
	return nil
}
