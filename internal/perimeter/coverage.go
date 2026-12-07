package perimeter

import "time"

// coverageKeep is the rolling span of the heavy-reader coverage set.
const coverageKeep = time.Hour

// defaultHeavyReaderRecords is the heavy-reader threshold when the budget leaves it unset.
const defaultHeavyReaderRecords = 50

// coverage is the set of distinct record hashes the heavy readers were served in the rolling
// hour, each with the time it was first served. The callers hold Gateway.mu.
type coverage struct {
	seen map[uint64]time.Time
}

// prune drops the hashes first served more than an hour before now.
func (c *coverage) prune(now time.Time) {
	cut := now.Add(-coverageKeep)
	for h, at := range c.seen {
		if at.Before(cut) {
			delete(c.seen, h)
		}
	}
}

// count returns how many distinct records the window holds.
func (c *coverage) count() int { return len(c.seen) }

// wouldAddNew returns how many distinct hashes are not in the window yet.
func (c *coverage) wouldAddNew(hashes []uint64) int {
	fresh := 0
	dup := make(map[uint64]struct{}, len(hashes))
	for _, h := range hashes {
		if _, ok := c.seen[h]; ok {
			continue
		}
		if _, ok := dup[h]; ok {
			continue
		}
		dup[h] = struct{}{}
		fresh++
	}
	return fresh
}

// add records hashes as served at now; a hash already in the window keeps its first time.
func (c *coverage) add(hashes []uint64, now time.Time) {
	if c.seen == nil {
		c.seen = make(map[uint64]time.Time, len(hashes))
	}
	for _, h := range hashes {
		if _, ok := c.seen[h]; !ok {
			c.seen[h] = now
		}
	}
}

// heavyThreshold is the distinct-record count at which a session is a heavy reader.
func heavyThreshold(b Budget) int {
	if b.HeavyReaderRecords > 0 {
		return b.HeavyReaderRecords
	}
	return defaultHeavyReaderRecords
}
