package witness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// SnapshotMaxFileBytes is the largest file a folder snapshot will hash. A
	// 2 MB cap keeps a stray video, database dump or node_modules artefact from
	// deciding the digest, while every source file a witness cares about fits.
	SnapshotMaxFileBytes int64 = 2 << 20
	// SnapshotMaxFiles caps one folder snapshot. Beyond it the walk stops and
	// says so: a digest over a silently truncated tree would be a lie.
	SnapshotMaxFiles = 5000

	// urlSnapshotTimeout is the whole request budget for a page, so a hanging
	// host cannot hold a witness run open.
	urlSnapshotTimeout = 20 * time.Second
	// urlSnapshotMaxBytes is the page cap. A page larger than this is refused
	// rather than truncated, because the hash must describe what was served.
	urlSnapshotMaxBytes int64 = 2 << 20
)

// SnapshotLimits is what a folder snapshot is allowed to spend. The zero value
// means "use the package defaults".
type SnapshotLimits struct {
	MaxFileBytes int64
	MaxFiles     int
}

// DefaultSnapshotLimits returns the caps SnapshotFolder applies.
func DefaultSnapshotLimits() SnapshotLimits {
	return SnapshotLimits{MaxFileBytes: SnapshotMaxFileBytes, MaxFiles: SnapshotMaxFiles}
}

func (l SnapshotLimits) withDefaults() SnapshotLimits {
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = SnapshotMaxFileBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = SnapshotMaxFiles
	}
	return l
}

// SnapshotFolder hashes a source tree into a Subject. Paths are relative to
// root and slash-separated, so the bundle never carries a machine-specific
// absolute path and the same tree on two machines gives the same digest.
func SnapshotFolder(ctx context.Context, root string) (Subject, error) {
	subj, _, _, err := SnapshotFolderChecked(ctx, root, DefaultSnapshotLimits(), nil)
	return subj, err
}

// SnapshotFolderWith is SnapshotFolder with explicit caps, and it reports what
// those caps left out. The notes are for the caller (the UI or the CLI); they
// are deliberately not part of the Subject, because a digest must only cover
// what was actually witnessed.
func SnapshotFolderWith(ctx context.Context, root string, lim SnapshotLimits) (Subject, []string, error) {
	subj, notes, _, err := SnapshotFolderChecked(ctx, root, lim, nil)
	return subj, notes, err
}

// SnapshotFolderChecked is SnapshotFolderWith plus the canaries the caller wants
// located in the tree. A canary that is merely named is not evidence; the bundle
// records where each one was actually found, and says plainly when one was not.
func SnapshotFolderChecked(ctx context.Context, root string, lim SnapshotLimits, canaries []string) (Subject, []string, []CanaryCheck, error) {
	lim = lim.withDefaults()
	abs, err := filepath.Abs(root)
	if err != nil {
		return Subject{}, nil, nil, fmt.Errorf("snapshot %s: %w", root, err)
	}
	// Resolve a symlinked root before walking: WalkDir does not follow the root
	// link, so the callback saw a non-dir non-file and the bundle came out with
	// zero files and a "valid" digest of an empty tree.
	if real, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		abs = real
	}
	info, err := os.Stat(abs)
	if err != nil {
		return Subject{}, nil, nil, fmt.Errorf("snapshot %s: %w", root, err)
	}
	if !info.IsDir() {
		return Subject{}, nil, nil, fmt.Errorf("snapshot %s: not a folder", root)
	}

	subj := Subject{Kind: "folder", Name: filepath.Base(abs), Files: []FileHash{}}
	var notes []string
	var checks []CanaryCheck
	// Only the repo's own .gitignore is honoured, exactly like dragnet: nested
	// ignore files would make the witness depend on whatever .gitignore a
	// dependency happened to ship.
	ignored := gitignore(abs)

	err = filepath.WalkDir(abs, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			// An unreadable subdirectory must not abort the whole witness run;
			// but it must be visible, because the digest then covers less.
			rel := relPath(abs, p)
			notes = append(notes, rel+": "+walkErr.Error()+", not witnessed")
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := relPath(abs, p)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if skipDir(d.Name()) || ignored(rel+"/") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			// Symlinks are skipped on purpose: one pointing outside the root
			// would make the fingerprint of the same repo differ per machine.
			return nil
		}
		if ignored(rel) || isWitnessFile(rel) {
			return nil
		}
		if len(subj.Files) >= lim.MaxFiles {
			notes = append(notes, fmt.Sprintf("file cap reached: witnessed the first %d files, the rest were not hashed", lim.MaxFiles))
			return filepath.SkipAll
		}
		fi, err := d.Info()
		if err != nil {
			notes = append(notes, rel+": "+err.Error()+", not witnessed")
			return nil
		}
		if fi.Size() > lim.MaxFileBytes {
			notes = append(notes, fmt.Sprintf("%s: %.1f MB is over the %.1f MB per-file cap, not witnessed",
				rel, float64(fi.Size())/(1<<20), float64(lim.MaxFileBytes)/(1<<20)))
			return nil
		}
		sum, body, err := hashFileBytes(p)
		if err != nil {
			notes = append(notes, rel+": "+err.Error()+", not witnessed")
			return nil
		}
		if len(canaries) > 0 {
			checks = locate(body, rel, canaries, checks)
		}
		subj.Files = append(subj.Files, FileHash{Path: rel, SHA256: sum})
		return nil
	})
	if err != nil {
		return Subject{}, notes, nil, fmt.Errorf("snapshot %s: %w", root, err)
	}

	// A canary that never turned up is still reported, as not found: the bundle
	// must not imply a mark is planted because it was named.
	found := map[string]bool{}
	for _, c := range checks {
		found[c.Value] = true
	}
	for _, v := range canaries {
		if !found[v] {
			checks = append(checks, CanaryCheck{Value: v, Found: false})
		}
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].Value < checks[j].Value })

	// The digest sorts its own copy, but a stable Subject also makes the JSON on
	// disk diffable and keeps CheckSubject's Changed list in path order.
	sort.Slice(subj.Files, func(i, j int) bool { return subj.Files[i].Path < subj.Files[j].Path })
	return subj, notes, checks, nil
}

// SnapshotURL witnesses one page: the HTML bytes are hashed as path "/", and
// third-party assets are left alone, because they belong to someone else and
// change without the app changing.
//
// No screenshot is taken: chromedp would pull a browser-automation dependency
// tree plus a Chrome install into a desktop app that does not otherwise need
// one, and a screenshot that failed at runtime would leave a bundle claiming a
// picture it never took. Screenshots therefore stay empty and the caller can
// see that in the bundle.
func SnapshotURL(ctx context.Context, target string) (Subject, error) {
	if !strings.Contains(target, "://") {
		// The demo apps are local HTTP; anything else gets TLS, because
		// witnessing a public page over plaintext would hash whatever the
		// network decided to serve.
		scheme := "https"
		host := strings.SplitN(target, ":", 2)[0]
		if host == "localhost" || host == "127.0.0.1" || strings.HasSuffix(host, ".local") {
			scheme = "http"
		}
		target = scheme + "://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return Subject{}, fmt.Errorf("snapshot url %q: %w", target, err)
	}
	if u.Host == "" {
		return Subject{}, fmt.Errorf("snapshot url %q: no host", target)
	}

	body, err := fetchPage(ctx, target)
	if err != nil {
		return Subject{}, fmt.Errorf("snapshot url %s: %w", target, err)
	}
	sum := sha256.Sum256(body)
	return Subject{
		Kind: "url",
		// The path is not stored: a URL subject is the host plus what it served
		// at witness time, and the caller keeps the exact target it asked for.
		Name:  u.Host,
		Files: []FileHash{{Path: "/", SHA256: hex.EncodeToString(sum[:])}},
	}, nil
}

func fetchPage(ctx context.Context, target string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, urlSnapshotTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Sentinel-Witness/0.1 (snapshot)")
	req.Header.Set("Accept", "text/html,*/*")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s", res.Status)
	}
	// Read one byte past the cap so an oversized page is detected instead of
	// silently hashed in half.
	body, err := io.ReadAll(io.LimitReader(res.Body, urlSnapshotMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > urlSnapshotMaxBytes {
		return nil, fmt.Errorf("page is larger than %d bytes", urlSnapshotMaxBytes)
	}
	return body, nil
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func relPath(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(rel)
}

// skipDir mirrors dragnet's folder walk: dependencies and build output are
// copies of code that is elsewhere, so hashing them would double-count the same
// content and make the digest change on every build.
func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".idea", ".vscode":
		return true
	case "dist", "build", "out", "coverage", ".next", ".nuxt", ".output":
		return true
	}
	return false
}

// isWitnessFile keeps a previously saved bundle out of the next snapshot: the
// bundle is written next to the subject, so without this a re-witness of the
// same folder would fail against the very file the last run produced.
func isWitnessFile(rel string) bool {
	return strings.HasSuffix(filepath.Base(rel), ".witness.json")
}

// gitignore returns a matcher for the repo's own .gitignore, copied from
// dragnet's scanner rather than imported: witness must not depend on the
// exposure scanner, and the two walks have to agree on what a repo contains.
// It supports the common cases (comments, directories, globs, negation) and is
// deliberately conservative: matching too little only means hashing a file we
// could skip.
func gitignore(root string) func(string) bool {
	body, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		return func(string) bool { return false }
	}
	var patterns, negations []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			negations = append(negations, strings.TrimPrefix(line, "!"))
			continue
		}
		patterns = append(patterns, strings.TrimPrefix(line, "/"))
	}
	match := func(p, rel string) bool {
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			return false
		}
		if strings.Contains(p, "*") {
			if ok, _ := filepath.Match(p, filepath.Base(rel)); ok {
				return true
			}
			ok, _ := filepath.Match(p, rel)
			return ok
		}
		if strings.Contains(p, "/") {
			return strings.HasPrefix(rel, p)
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == p {
				return true
			}
		}
		return false
	}
	return func(rel string) bool {
		for _, n := range negations {
			if match(n, rel) {
				return false
			}
		}
		for _, p := range patterns {
			if match(p, rel) {
				return true
			}
		}
		return false
	}
}

// locate appends the first occurrence of each canary in body, if any. One
// occurrence per canary per file is enough: the question is "is it here", and a
// second sighting in the same file adds nothing a reader can act on.
func locate(body []byte, rel string, canaries []string, checks []CanaryCheck) []CanaryCheck {
	for _, v := range canaries {
		if v == "" || alreadyLocated(checks, v) {
			continue
		}
		if at := bytes.Index(body, []byte(v)); at >= 0 {
			checks = append(checks, CanaryCheck{
				Value: v,
				File:  rel,
				Line:  1 + bytes.Count(body[:at], []byte{'\n'}),
				Found: true,
			})
		}
	}
	return checks
}

func alreadyLocated(checks []CanaryCheck, value string) bool {
	for _, c := range checks {
		if c.Value == value && c.Found {
			return true
		}
	}
	return false
}

// hashFileBytes is hashFile with the bytes returned, so the walk can look for
// canaries without reading every file twice.
func hashFileBytes(p string) (string, []byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	h := sha256.New()
	var buf bytes.Buffer
	if _, err := io.Copy(io.MultiWriter(h, &buf), f); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), buf.Bytes(), nil
}
