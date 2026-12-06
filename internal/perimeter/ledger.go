package perimeter

import (
	"bytes"
	"container/list"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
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

// ledgerLine is one JSONL entry. A "mark" line records the per-session suffix served on a
// decoy row; an "order" line records the key order used for one record shape.
type ledgerLine struct {
	TS      string   `json:"ts"`
	Session string   `json:"session"`
	Type    string   `json:"type"`
	Shape   string   `json:"shape,omitempty"`
	Order   []string `json:"order,omitempty"`
	Mark    string   `json:"mark,omitempty"`
	Canary  string   `json:"canary,omitempty"`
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
}

// newMarkLedger returns a ledger for path, or nil when path is empty (tripwire disabled).
func newMarkLedger(path string) *markLedger {
	if path == "" {
		return nil
	}
	return &markLedger{path: path, seen: make(map[string]*list.Element), lru: list.New()}
}

// writeOrder records the key order for session and shape, once.
func (l *markLedger) writeOrder(session, shape string, order []string) {
	if l == nil {
		return
	}
	l.writeOnce("order|"+session+"|"+shape, &ledgerLine{
		TS: time.Now().UTC().Format(time.RFC3339Nano), Session: session, Type: "order", Shape: shape, Order: order,
	})
}

// writeMark records the mark a decoy row carried for session and canary, once.
func (l *markLedger) writeMark(session, canary, mark string) {
	if l == nil {
		return
	}
	l.writeOnce("mark|"+session+"|"+canary, &ledgerLine{
		TS: time.Now().UTC().Format(time.RFC3339Nano), Session: session, Type: "mark", Mark: mark, Canary: canary,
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

// appendLocked writes one JSON line to the open file. The caller holds l.mu.
func (l *markLedger) appendLocked(line *ledgerLine) error {
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	_, err = l.f.Write(append(b, '\n'))
	return err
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
		switch prev.Type {
		case "order":
			keys = append(keys, "order|"+prev.Session+"|"+prev.Shape)
		case "mark":
			keys = append(keys, "mark|"+prev.Session+"|"+prev.Canary)
		}
		if len(keys) == ledgerReplayBatch {
			flush()
		}
	}
	flush()
	l.mu.Lock()
	l.f = f
	l.mu.Unlock()
	return nil
}
