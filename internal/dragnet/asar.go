package dragnet

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
)

// An asar archive is what Electron packs an app into. Its header is a JSON index
// of file names, offsets and sizes; the file bytes follow it unencrypted. ASAR
// integrity checks detect tampering, they do not hide the code, so everything in
// the archive counts as shipped.
const (
	asarMaxArchive = 64 << 20 // archives larger than this are not read
	asarMaxHeader  = 16 << 20
	asarMaxEntries = 5000
	asarMaxInner   = 1 << 20 // one inner file above this is not read
)

var errAsar = errors.New("not a readable asar archive")

// asarNode is one entry of the index: a directory holds Files, a file holds
// Size and Offset (a decimal string), and unpacked or linked entries have no
// bytes in the archive.
type asarNode struct {
	Files    map[string]asarNode `json:"files"`
	Size     int64               `json:"size"`
	Offset   string              `json:"offset"`
	Unpacked bool                `json:"unpacked"`
	Link     string              `json:"link"`
}

// asarEntry is one file's bytes inside the archive.
type asarEntry struct {
	name string
	off  int64
	size int64
}

// asarResult is what one archive gave the scan.
type asarResult struct {
	findings []Finding
	files    int
	bytes    int64
	skipped  int // entries whose bytes are not in the archive
}

// scanAsar reads the index of the archive at abs, then runs the same text rules
// as a folder file over each text entry. archiveRel is the archive's
// folder-relative path; inner findings are named archiveRel!/entry.
func scanAsar(abs, archiveRel string) (asarResult, error) {
	return scanAsarBudget(abs, archiveRel, asarMaxArchive)
}

// scanAsarBudget is scanAsar with the cap on the total bytes read from one
// archive given, so a test can reach the cap without reading 64 MiB.
func scanAsarBudget(abs, archiveRel string, budget int64) (asarResult, error) {
	// Open follows symlinks, so a link would read whatever it points at. Only a regular file is read.
	li, err := os.Lstat(abs)
	if err != nil {
		return asarResult{}, err
	}
	if !li.Mode().IsRegular() {
		return asarResult{}, fmt.Errorf("%w: not a regular file", errAsar)
	}
	f, err := os.Open(abs)
	if err != nil {
		return asarResult{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return asarResult{}, err
	}
	if st.Size() > asarMaxArchive {
		return asarResult{}, fmt.Errorf("archive is larger than %d MiB", asarMaxArchive>>20)
	}
	entries, skipped, err := asarIndex(f, st.Size())
	if err != nil {
		return asarResult{}, err
	}
	res := asarResult{skipped: skipped}
	for _, e := range entries {
		if !asarText(e.name) || e.size > asarMaxInner {
			continue
		}
		rel := archiveRel + "!/" + e.name
		if classifyPath(e.name) == ClassVendored {
			continue
		}
		// Index ranges may overlap, so the same bytes can be listed many times. The
		// total read from one archive is capped at budget.
		if res.bytes+e.size > budget {
			res.skipped++
			continue
		}
		body := make([]byte, e.size)
		if _, err := f.ReadAt(body, e.off); err != nil && !errors.Is(err, io.EOF) {
			res.skipped++
			continue
		}
		res.files++
		res.bytes += int64(len(body))
		if path.Ext(e.name) == ".map" {
			res.findings = append(res.findings, mapFindings(rel, body, ClassClient)...)
			continue
		}
		text := string(body)
		// Everything in an archive ships, so the text is read as client code.
		// analyzeFile gates the exposure rules on the path class; when that gate
		// is closed for this name, the exposure rules run here instead.
		res.findings = append(res.findings, fileFindings(rel, text, ClassClient)...)
		if classifyPath(rel) != ClassClient {
			loc := func(line int) Location { return Location{File: rel, Line: line} }
			res.findings = append(res.findings, exposureFindings(rel, text, kindOf(rel), loc)...)
		}
	}
	return res, nil
}

// asarIndex reads the header and returns every entry with its bytes inside the
// archive. It reports how many entries have no bytes there.
func asarIndex(r io.ReaderAt, size int64) ([]asarEntry, int, error) {
	var pre [16]byte
	if size < int64(len(pre)) {
		return nil, 0, errAsar
	}
	if _, err := r.ReadAt(pre[:], 0); err != nil {
		return nil, 0, errAsar
	}
	if binary.LittleEndian.Uint32(pre[0:4]) != 4 {
		return nil, 0, errAsar
	}
	hdr := int64(binary.LittleEndian.Uint32(pre[4:8]))
	jlen := int64(binary.LittleEndian.Uint32(pre[12:16]))
	if hdr < 8 || hdr > asarMaxHeader || 8+hdr > size || jlen <= 0 || 16+jlen > 8+hdr {
		return nil, 0, errAsar
	}
	index := make([]byte, jlen)
	if _, err := r.ReadAt(index, 16); err != nil {
		return nil, 0, errAsar
	}
	var root asarNode
	if err := json.Unmarshal(index, &root); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errAsar, err)
	}
	var out []asarEntry
	skipped := 0
	if err := asarWalk(root.Files, "", 8+hdr, size, &out, &skipped); err != nil {
		return nil, 0, err
	}
	return out, skipped, nil
}

// asarWalk flattens the index. base is the offset where file bytes begin.
func asarWalk(files map[string]asarNode, prefix string, base, size int64, out *[]asarEntry, skipped *int) error {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		n := files[name]
		p := path.Join(prefix, name)
		if n.Files != nil {
			if err := asarWalk(n.Files, p, base, size, out, skipped); err != nil {
				return err
			}
			continue
		}
		if len(*out)+*skipped >= asarMaxEntries {
			return fmt.Errorf("%w: more than %d entries", errAsar, asarMaxEntries)
		}
		if n.Unpacked || n.Link != "" {
			*skipped++
			continue
		}
		off, err := strconv.ParseInt(n.Offset, 10, 64)
		if err != nil || off < 0 || n.Size < 0 || base+off+n.Size > size {
			return fmt.Errorf("%w: entry %q lies outside the archive", errAsar, p)
		}
		*out = append(*out, asarEntry{name: p, off: base + off, size: n.Size})
	}
	return nil
}

// asarText reports whether an inner entry holds text the rules read.
func asarText(name string) bool {
	switch path.Ext(name) {
	case ".js", ".cjs", ".mjs", ".json", ".html", ".htm", ".map":
		return true
	}
	return false
}
