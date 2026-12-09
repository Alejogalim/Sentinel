package lineup

import (
	"bytes"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"sort"
	"strings"

	"github.com/corona10/goimagehash"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// pHashDistance is the Hamming distance between two images' 64-bit perceptual
// hashes: 0 for the same picture, 64 for nothing in common. A screenshot that
// will not decode is reported as the "different" end rather than as an error,
// because one broken image must not sink a whole comparison.
func pHashDistance(a, b []byte) (int, error) {
	ha, err := hashOf(a)
	if err != nil {
		return 64, err
	}
	hb, err := hashOf(b)
	if err != nil {
		return 64, err
	}
	d, err := ha.Distance(hb)
	if err != nil {
		return 64, err
	}
	return d, nil
}

func hashOf(png []byte) (*goimagehash.ImageHash, error) {
	img, _, err := image.Decode(bytes.NewReader(png))
	if err != nil {
		return nil, fmt.Errorf("lineup: decode screenshot: %w", err)
	}
	return goimagehash.PerceptionHash(img)
}

// a11yJaccard is the overlap of the two apps' accessibility trees, as sets of
// 3-shingles over the (role, name, depth) sequence. Names are kept because a
// copied layout usually copies its labels; depth is kept because a copied tree
// tends to nest the same way. A shingle set is used rather than a node set so
// the order of a page's structure counts.
//
// It is the mean of two readings of the same sequence: with names, and with
// data cells and body text masked. A catalog table is mostly cells whose text
// is the data, and two apps holding different stock share almost none of it —
// the named shingles then measure how much inventory they have in common, not
// the layout. The structural reading masks that data and keeps the labels that
// carry layout identity; the pair keeps both signals without one drowning the
// other.
func a11yJaccard(original, suspect []a11yNode) float64 {
	named, structural := a11yParts(original, suspect)
	return (named + structural) / 2
}

// a11yParts returns the named and the structural readings separately, which is
// what the report stores and the strength uses.
func a11yParts(original, suspect []a11yNode) (named, structural float64) {
	return jaccard(shingles(original), shingles(suspect)),
		jaccard(shingles(structuralNodes(original)), shingles(structuralNodes(suspect)))
}

// dataRoles are the accessibility roles whose name is the app's data or body
// copy, not its structure: a table cell's text is its stock, a paragraph's text
// is its content. Masking them lets the structural reading compare two apps
// that hold different inventory.
var dataRoles = map[string]bool{
	"cell": true, "gridcell": true, "columnheader": true, "rowheader": true,
	"textbox": true, "searchbox": true, "paragraph": true, "text": true,
	"statictext": true, "option": true, "listitem": true, "code": true,
	"term": true, "definition": true,
}

// structuralNodes masks the data roles' names and keeps the structural labels
// (headings, buttons, navigation, table names), so the structural reading is
// about the layout a person sees rather than the rows they read.
func structuralNodes(nodes []a11yNode) []a11yNode {
	out := make([]a11yNode, len(nodes))
	for i, n := range nodes {
		out[i] = n
		if dataRoles[strings.ToLower(n.Role)] {
			out[i].Name = ""
		}
	}
	return out
}

// unnamed blanks every name, leaving one (role, depth) per node.
func unnamed(nodes []a11yNode) []a11yNode {
	out := make([]a11yNode, len(nodes))
	for i, n := range nodes {
		out[i] = a11yNode{Role: n.Role, Depth: n.Depth}
	}
	return out
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		// Both sides exposed nothing. Two empty trees are not evidence of
		// similarity: a page that blocks the accessibility tree on both sides
		// would otherwise read as a perfect copy.
		return 0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for s := range a {
		if b[s] {
			inter++
		}
	}
	return float64(inter) / float64(len(a)+len(b)-inter)
}

// shingles is the set of 3-node windows over a tree, as comparable strings.
func shingles(nodes []a11yNode) map[string]bool {
	out := map[string]bool{}
	if len(nodes) == 0 {
		return out
	}
	if len(nodes) < 3 {
		out[shingleKey(nodes)] = true
		return out
	}
	for i := 0; i+3 <= len(nodes); i++ {
		out[shingleKey(nodes[i:i+3])] = true
	}
	return out
}

func shingleKey(nodes []a11yNode) string {
	var b strings.Builder
	for _, n := range nodes {
		fmt.Fprintf(&b, "%s\x1f%s\x1f%d\x1e", n.Role, strings.ToLower(n.Name), n.Depth)
	}
	return b.String()
}

// nodesOf flattens every step's accessibility tree into one list, which is what
// the Jaccard compares: the same flow on both sides, step order preserved.
func nodesOf(shots []stepShot) []a11yNode {
	var out []a11yNode
	for _, s := range shots {
		out = append(out, s.nodes...)
	}
	return out
}

// structuralOf is nodesOf with the data cells and body text masked.
func structuralOf(shots []stepShot) []a11yNode {
	var out []a11yNode
	for _, s := range shots {
		out = append(out, structuralNodes(s.nodes)...)
	}
	return out
}

// decodeSuspect runs Tripwire over everything the suspect offered: its folder
// when it has one, every JSON/HTML body the browser received, and the text each
// page rendered. The three are concatenated per source so a hit keeps the
// file name or step it came from.
func decodeSuspect(root string, shots []stepShot, canaries, ledgers []string) (TripwireEvidence, error) {
	var hits []tripwire.Hit
	var sessionsList, candidateList []tripwire.SessionMatch
	var skipFiles []string
	scannedFiles, scannedBytes := 0, int64(0)
	merge := func(d tripwire.Decoded) {
		hits = append(hits, d.Hits...)
		sessionsList = mergeMatches(sessionsList, d.Sessions)
		candidateList = mergeMatches(candidateList, d.Candidates)
		skipFiles = append(skipFiles, d.Skipped...)
		scannedFiles += d.ScannedFiles
		scannedBytes += d.ScannedBytes
	}

	// The folder is decoded first and its error is returned: a mistyped root or
	// an unreadable directory is a failure to look, and reporting it as "no mark
	// found" would be a clean bill of health for a folder nobody read.
	var folderErr error
	if strings.TrimSpace(root) != "" {
		if d, err := tripwire.DecodePathLedgers(root, canaries, ledgers); err != nil {
			folderErr = err
		} else {
			merge(d)
		}
	}

	for i, shot := range shots {
		for j, body := range shot.responses {
			where := fmt.Sprintf("response step %d #%d", i+1, j+1)
			if d, err := tripwire.DecodeLedgers(bytes.NewReader(body), canaries, ledgers); err == nil {
				merge(renameHits(d, where))
			}
		}
		if shot.text != "" {
			where := fmt.Sprintf("page text step %d", i+1)
			if d, err := tripwire.DecodeLedgers(strings.NewReader(shot.text), canaries, ledgers); err == nil {
				merge(renameHits(d, where))
			}
		}
	}

	// One hit per (canary, mark, where): a page and its JSON body both carrying a
	// SKU would otherwise read as two copies of it.
	return TripwireEvidence{
		Hits:         dedupeHits(hits),
		Sessions:     sortMatches(sessionsList),
		Candidates:   sortMatches(candidateList),
		Skipped:      uniqueSorted(skipFiles),
		ScannedFiles: scannedFiles,
		ScannedBytes: scannedBytes,
	}, folderErr
}

// mergeEvidence unions two decoded halves of the same suspect: its folder and
// its captured flow.
func mergeEvidence(a, b TripwireEvidence) TripwireEvidence {
	return TripwireEvidence{
		Hits:         dedupeHits(append(append([]tripwire.Hit{}, a.Hits...), b.Hits...)),
		Sessions:     sortMatches(mergeMatches(a.Sessions, b.Sessions)),
		Candidates:   sortMatches(mergeMatches(a.Candidates, b.Candidates)),
		Skipped:      uniqueSorted(append(append([]string{}, a.Skipped...), b.Skipped...)),
		ScannedFiles: a.ScannedFiles + b.ScannedFiles,
		ScannedBytes: a.ScannedBytes + b.ScannedBytes,
	}
}

// renameHits replaces the decoder's generic "input" location with the source
// the body came from, so a report says which step carried the mark.
func renameHits(d tripwire.Decoded, where string) tripwire.Decoded {
	for i := range d.Hits {
		if d.Hits[i].Where == "input" {
			d.Hits[i].Where = where
		}
	}
	return d
}

func dedupeHits(hits []tripwire.Hit) []tripwire.Hit {
	seen := map[string]bool{}
	out := make([]tripwire.Hit, 0, len(hits))
	for _, h := range hits {
		key := h.Canary + "\x00" + h.Mark + "\x00" + h.Where
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Where != out[j].Where {
			return out[i].Where < out[j].Where
		}
		return out[i].Canary < out[j].Canary
	})
	return out
}

// mergeMatches unions two session lists, keeping the earliest firstSeen and
// merging evidence, so a session found in two sources reads as one line.
func mergeMatches(a, b []tripwire.SessionMatch) []tripwire.SessionMatch {
	index := map[string]int{}
	for i, s := range a {
		index[s.Session] = i
	}
	for _, s := range b {
		if i, ok := index[s.Session]; ok {
			for _, e := range s.Evidence {
				a[i].Evidence = appendUnique(a[i].Evidence, e)
			}
			if a[i].FirstSeen == "" || (s.FirstSeen != "" && s.FirstSeen < a[i].FirstSeen) {
				a[i].FirstSeen = s.FirstSeen
			}
			continue
		}
		index[s.Session] = len(a)
		a = append(a, s)
	}
	return a
}

func appendUnique(xs []string, v string) []string {
	for _, x := range xs {
		if x == v {
			return xs
		}
	}
	return append(xs, v)
}

// uniqueSorted drops repeats and sorts, so a file named by two sources is
// reported once.
func uniqueSorted(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

func sortMatches(ms []tripwire.SessionMatch) []tripwire.SessionMatch {
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].Session < ms[j].Session })
	if ms == nil {
		return []tripwire.SessionMatch{}
	}
	return ms
}
