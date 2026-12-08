package dragnet

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// LogicStillPresent reports whether a file still carries a logic finding under the
// rules a folder scan applies to it. It makes the same decisions readFolder makes
// for the file: the scan must read it (no skipped folder on the way, not ignored
// by .sentinelignore, a scannable name, within the size cap, not a source map or
// doc), and the file must be browser code, since only browser code carries logic
// findings. A missing file carries nothing.
func LogicStillPresent(root, rel string) (bool, error) {
	abs, err := fixRoot(root)
	if err != nil {
		return false, err
	}
	rel = path.Clean(filepath.ToSlash(rel))
	full, err := fixFile(abs, rel)
	if err != nil {
		return false, err
	}
	ignore := loadGitignore(abs)
	sentinel := loadSentinelIgnore(abs)
	if classifyPath(rel) != ClassClient || sentinel.ignored(rel, false) || isLockfile(rel) || !scannedPath(rel, ignore) || path.Ext(rel) == ".map" || kindOf(rel) == KindDoc {
		return false, nil
	}
	st, err := os.Stat(full)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("logic check: stat %s: %w", rel, err)
	}
	if st.Size() > maxFileBytes {
		return false, nil
	}
	body, err := os.ReadFile(full)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("logic check: read %s: %w", rel, err)
	}
	if isToolingFile(rel, body, folderToolingMarks(abs, ignore)) {
		return false, nil
	}
	text := string(body)
	loc := func(line int) Location { return Location{File: rel, Line: line} }
	if len(logicFindings(text, loc)) > 0 {
		return true, nil
	}
	return decisionTables && len(decisionTableFindings(rel, text, loc)) > 0, nil
}

// scannedPath reports whether a folder scan reads rel at all: no folder on the way
// is skipped, the file is not ignored, and the scan reads its name.
func scannedPath(rel string, ignore func(string) bool) bool {
	if !scannable(path.Base(rel)) || ignore(rel) {
		return false
	}
	parts := strings.Split(rel, "/")
	for i := range len(parts) - 1 {
		if shouldSkipDir(parts[i], strings.Join(parts[:i+1], "/"), ignore) {
			return false
		}
	}
	return true
}

// folderToolingMarks is the tooling pre-pass of a folder scan, reduced to the
// package.json files: the walk keeps the same folders and files, and toolingMarks
// reads which paths each one marks as terminal tooling.
func folderToolingMarks(abs string, ignore func(string) bool) map[string]bool {
	var pkgs []walkedFile
	_ = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(abs, p)
		if d.IsDir() {
			if rel != "." && shouldSkipDir(d.Name(), rel, ignore) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "package.json" || ignore(rel) {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > maxFileBytes {
			return nil
		}
		pkgs = append(pkgs, walkedFile{abs: p, rel: filepath.ToSlash(rel)})
		return nil
	})
	return toolingMarks(pkgs)
}
