package tripwire

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// LedgerEntry is one line of Perimeter's watermark ledger, as an evidence pack
// reads it. It is the raw record plus the hash that chains it to the line
// before it: the chain is what makes "this line was not edited" checkable
// without trusting the process that wrote it.
type LedgerEntry struct {
	Line    int      `json:"line"` // 1-based, as a reader counts file lines
	TS      string   `json:"ts"`
	Session string   `json:"session"`
	Type    string   `json:"type"` // "order" | "mark" | "served"
	Shape   string   `json:"shape,omitempty"`
	Order   []string `json:"order,omitempty"`
	Mark    string   `json:"mark,omitempty"`
	Canary  string   `json:"canary,omitempty"`
	// Served is the exact identity value a decoy data row carried for this session: the row's
	// id, in the app's own id format, with the session's bits inside it. Since Tripwire v3 a
	// decoy row's mark is its id rather than a "<canary>-<MARK8>" suffix, so this is the value a
	// clone's text contains and decode matches. It is empty on older lines and on lines for a
	// decoy page or an honest-file reference, which still carry Mark.
	Served  string `json:"served,omitempty"`
	IP      string `json:"ip,omitempty"` // legacy lines: written before retention existed
	IPHash  string `json:"ip_hash,omitempty"`
	UA      string `json:"ua,omitempty"`
	Path    string `json:"path,omitempty"`
	Status  int    `json:"status,omitempty"`
	BodySHA string `json:"body_sha,omitempty"`
	Records int    `json:"records,omitempty"`
	Prev    string `json:"prev,omitempty"`
	Hash    string `json:"hash"` // SHA-256 of this line's bytes, the next line's Prev
}

// ChainReport is the answer to "was this ledger edited". Legacy counts lines
// written before the chain existed: they cannot be verified, and saying so is
// better than calling them intact.
type ChainReport struct {
	Lines     int      `json:"lines"`
	Chained   int      `json:"chained"` // lines whose Prev matched the line before
	Legacy    int      `json:"legacy"`  // lines with no Prev (written before the chain)
	OK        bool     `json:"ok"`      // every chained line links, and the file ends cleanly
	FirstHash string   `json:"firstHash,omitempty"`
	LastHash  string   `json:"lastHash,omitempty"`
	Problems  []string `json:"problems,omitempty"`
}

// ReadLedger reads a JSONL ledger. A missing file is an empty ledger, not an
// error: an app that never served a marked record has nothing to attest, and a
// pack that says so is more useful than one that fails to build.
//
// A line that does not parse is an error. Skipping it would silently shrink the
// evidence and turn tampering into "no hits".
func ReadLedger(path string) ([]LedgerEntry, error) {
	if strings.TrimSpace(path) == "" {
		return []LedgerEntry{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []LedgerEntry{}, nil
		}
		return nil, fmt.Errorf("tripwire: read ledger: %w", err)
	}
	defer f.Close()

	out := []LedgerEntry{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	line := 0
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		var e LedgerEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("tripwire: ledger line %d: %w", line, err)
		}
		e.Line = line
		sum := sha256.Sum256(raw)
		e.Hash = hex.EncodeToString(sum[:])
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("tripwire: read ledger: %w", err)
	}
	return out, nil
}

// VerifyChain walks a ledger in file order and checks each line's Prev against
// the hash of the line before it. A break is reported with its line number: the
// first line that does not link is the first line that was altered, which is
// what a reader needs to know.
//
// It is not a signature. It proves the file was not edited *after* it was
// written; the pack's own signature is what stops the whole file being replaced.
func VerifyChain(entries []LedgerEntry) ChainReport {
	rep := ChainReport{Lines: len(entries)}
	if len(entries) == 0 {
		rep.OK = true
		return rep
	}
	rep.FirstHash = entries[0].Hash
	rep.LastHash = entries[len(entries)-1].Hash
	for i, e := range entries {
		if e.Prev == "" {
			rep.Legacy++
			if i > 0 && entries[i-1].Prev != "" && !chainBroken(rep.Problems) {
				// A legacy line after a chained one means the file was rewritten
				// by an older build or spliced; report it rather than pass it.
				rep.Problems = append(rep.Problems, fmt.Sprintf("line %d has no chain link but follows chained lines", e.Line))
			}
			continue
		}
		if i == 0 {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d is chained but is the first line", e.Line))
			continue
		}
		if e.Prev != entries[i-1].Hash {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d does not link to line %d", e.Line, entries[i-1].Line))
			continue
		}
		rep.Chained++
	}
	rep.OK = len(rep.Problems) == 0
	return rep
}

// chainBroken reports whether a problem has already been recorded, so a legacy
// splice after a break is not reported twice.
func chainBroken(problems []string) bool { return len(problems) > 0 }
