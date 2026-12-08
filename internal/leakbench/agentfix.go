package leakbench

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// blankFlagged stands in for the agent fix. Autofix cannot rewrite a hand-written
// literal, so the agent closes every planted leak the scanner flagged. Only
// positives the scanner flagged are touched: a missed leak stays in its file,
// which is the gap the closure test cannot see by design.
//
// A file the scanner reports as a whole (a committed sensitive file, a finding
// with no line) is removed from the tree, which is what the finding's fix says.
// Anything else has the planted value removed in place.
//
// It returns how many leaks were closed.
func blankFlagged(root string, leaks []Leak, results []Result, findings []dragnet.Finding) (int, error) {
	if len(results) != len(leaks) {
		return 0, fmt.Errorf("blankFlagged: %d results for %d leaks", len(results), len(leaks))
	}
	whole := map[string]bool{}
	for _, f := range findings {
		if f.Category == dragnet.CatSecret && f.Location.Line == 0 {
			whole[filepath.ToSlash(f.Location.File)] = true
		}
	}
	n := 0
	for i, l := range leaks {
		if l.Twin || !flagged(results[i]) {
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(l.File))
		if whole[l.File] {
			if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
				return n, err
			}
			n++
			continue
		}
		body, err := os.ReadFile(full)
		if err != nil {
			return n, err
		}
		out, err := closeLeak(body, l)
		if err != nil {
			return n, err
		}
		if err := os.WriteFile(full, out, 0o644); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// closeLeak removes one planted value from a file. A plaintext marker is blanked
// in place, so quoted contexts keep their syntax (`""`, `KEY=`). An encoded or
// split value (evasion placements) has no plaintext to find, so the agent
// removes the planted line instead. Lines are blanked, not deleted, so the
// other findings keep their line numbers.
func closeLeak(body []byte, l Leak) ([]byte, error) {
	if bytes.Contains(body, []byte(l.Marker)) {
		return bytes.ReplaceAll(body, []byte(l.Marker), nil), nil
	}
	lines := bytes.Split(body, []byte("\n"))
	if l.LineStart < 1 || l.LineEnd > len(lines) || l.LineStart > l.LineEnd {
		return nil, fmt.Errorf("%s: planted line %d-%d out of range in %s", l.ID, l.LineStart, l.LineEnd, l.File)
	}
	for ln := l.LineStart; ln <= l.LineEnd; ln++ {
		lines[ln-1] = nil
	}
	return bytes.Join(lines, []byte("\n")), nil
}

// flagged says the scanner raised a secret finding on the planted line, at any
// severity. A demoted hit is still an open finding.
func flagged(r Result) bool {
	return r.Outcome == OutcomeHit || r.Outcome == OutcomeDemoted
}
