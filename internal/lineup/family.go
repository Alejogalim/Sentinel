package lineup

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// FamilyMarks returns every mark a comparison of appID should search: the
// canaries of the whole app family. A family is every app row with the same
// name once "source" is ignored (the web app and the source folder it was
// built from are two rows), or the same live origin. Retired marks count: a
// copy can carry a mark planted before the set was regenerated.
//
// The apps are returned with the marks so a screen can name whose marks they
// are ("Tradequote + Tradequote source").
func FamilyMarks(ctx context.Context, st *store.Store, appID int64) ([]Mark, []store.App, error) {
	app, err := st.GetApp(ctx, appID)
	if err != nil {
		return nil, nil, err
	}
	apps, err := st.ListApps(ctx)
	if err != nil {
		return nil, nil, err
	}
	wantName := familyName(app.Name)
	wantOrigin := appOrigin(app.URL)
	family := make([]store.App, 0, 2)
	for _, a := range apps {
		if a.ID == app.ID || (wantName != "" && familyName(a.Name) == wantName) ||
			(wantOrigin != "" && appOrigin(a.URL) == wantOrigin) {
			family = append(family, a)
		}
	}
	if len(family) == 0 {
		family = []store.App{app}
	}

	seen := map[string]bool{}
	marks := []Mark{}
	for _, a := range family {
		cans, err := st.ListCanariesForDecode(ctx, a.ID)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range cans {
			v := strings.TrimSpace(c.Value)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			kind := c.Kind
			if kind == "" {
				kind = tripwire.KindOf(v)
			}
			marks = append(marks, Mark{Value: v, Kind: kind, AppID: a.ID})
		}
	}
	return marks, family, nil
}

// familyName normalizes an app name so "Tradequote" and "Tradequote source"
// (or "Tradequote (source)") are one family. Only the source qualifier is
// dropped: two genuinely different apps that share a word keep their names.
func familyName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "(", " ")
	name = strings.ReplaceAll(name, ")", " ")
	fields := strings.Fields(name)
	out := fields[:0]
	for _, f := range fields {
		switch f {
		case "source", "src", "code", "case":
			continue
		}
		out = append(out, f)
	}
	return strings.Join(out, " ")
}

// appOrigin is an app URL's scheme://host, or "" when it has none. A folder
// app has no origin of its own and only joins a family by name.
func appOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	o, err := originOf(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(o)
}

// searchedOf records how much evidence the run could have found.
func searchedOf(opts Options) Searched {
	s := Searched{Marks: len(opts.Marks), Ledgers: ledgerRefs(opts.ledgerPaths())}
	for _, m := range opts.Marks {
		if StrongMark(m) {
			s.Strong++
		}
	}
	return s
}

// ledgerRefs describes each ledger that exists, with its line count and its
// first and last line, so a report shows what was read rather than a path.
func ledgerRefs(paths []string) []LedgerRef {
	out := []LedgerRef{}
	for _, p := range paths {
		body, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lines := []string{}
		for _, raw := range strings.Split(string(body), "\n") {
			if strings.TrimSpace(raw) != "" {
				lines = append(lines, strings.TrimSpace(raw))
			}
		}
		ref := LedgerRef{Path: p, Lines: len(lines)}
		if len(lines) > 0 {
			ref.Head = oneLine(lines[0], 160)
			ref.Tail = oneLine(lines[len(lines)-1], 160)
		}
		out = append(out, ref)
	}
	return out
}

// applyMarks restores each hit's stored kind and re-derives strong/weak from
// it. The decoder infers a kind from the value shape, which is a good guess for
// bare strings but not the app's own kind; the mark the user planted is.
func applyMarks(ev *TripwireEvidence, marks []Mark) {
	kind := make(map[string]string, len(marks))
	for _, m := range marks {
		if v := strings.TrimSpace(m.Value); v != "" {
			kind[v] = m.Kind
		}
	}
	for i := range ev.Hits {
		h := &ev.Hits[i]
		if k, ok := kind[h.Canary]; ok && k != "" {
			h.Kind = k
		}
		if h.Kind == tripwire.KindRecord {
			// A served id is decoded as KindRecord and is always strong; a
			// planted record is strong by the same rule.
			h.Strong = true
			continue
		}
		h.Strong = tripwire.StrongValue(h.Kind, h.Canary)
	}
}

// repoCloneTimeout and maxRepoBytes bound a clone: a huge or hung repository
// must not become an afternoon or a full disk.
const (
	repoCloneTimeout = 120 * time.Second
	maxRepoBytes     = 200 << 20
	maxZipBytes      = 200 << 20
)

// resolveSuspect turns a suspect's Root/Repo into a path Tripwire can read.
// A folder is used as given; a zip is extracted to a temp dir; a repo is
// shallow-cloned into one. The returned cleanup removes whatever was created.
// A root that is a symlink is resolved first: filepath.WalkDir does not follow
// a symlink root, so decoding it would read nothing and report a clean "no
// marks" for a folder nobody looked at.
func resolveSuspect(ctx context.Context, s Suspect) (root string, cleanup func(), notes []string, err error) {
	root = strings.TrimSpace(s.Root)
	repo := strings.TrimSpace(s.Repo)
	defer func() {
		// A path names the part of the folder or clone the report is about (a
		// Nightscope hit names the page it found). It stays inside the root and
		// only applies to a directory: a single saved HAR is the whole input.
		if err != nil || strings.TrimSpace(s.Path) == "" {
			return
		}
		if info, statErr := os.Stat(root); statErr == nil && info.IsDir() {
			root = withinRoot(root, s.Path)
		}
	}()
	if root != "" {
		resolved, evalErr := filepath.EvalSymlinks(root)
		if evalErr != nil {
			return "", nil, nil, fmt.Errorf("lineup: suspect folder: %s: %w", root, evalErr)
		}
		root = resolved
		info, statErr := os.Stat(root)
		if statErr != nil {
			return "", nil, nil, fmt.Errorf("lineup: suspect folder: %s: %w", root, statErr)
		}
		if info.IsDir() {
			if repo != "" && !rootIsCloneOf(root, repo) {
				notes = append(notes, "both a folder and a repo were given; the folder was read")
			}
			return root, nil, notes, nil
		}
		if strings.EqualFold(filepath.Ext(root), ".zip") {
			dir, err := extractZip(root)
			if err != nil {
				return "", nil, nil, err
			}
			return dir, func() { _ = os.RemoveAll(dir) }, nil, err
		}
		// A saved HAR or a single file: the decoder reads it as one body.
		return root, nil, notes, nil
	}
	if repo == "" {
		// A URL-only suspect has no bytes to decode; capture is the evidence.
		return "", nil, notes, nil
	}
	dir, err := cloneRepo(ctx, repo, s.Commit)
	if err != nil {
		return "", nil, nil, err
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil, nil
}

// extractZip unpacks a suspect archive into a temp dir. Entries are written
// under the target only (a "../" in a name cannot escape), and the unpacked
// size is capped so a zip bomb fails rather than fills the disk.
func extractZip(path string) (string, error) {
	r, err := zip.OpenReader(path)
	if err != nil {
		return "", fmt.Errorf("lineup: suspect zip: %w", err)
	}
	defer r.Close()
	dir, err := os.MkdirTemp("", "sentinel-lineup-zip-*")
	if err != nil {
		return "", fmt.Errorf("lineup: temp dir: %w", err)
	}
	var total int64
	for _, f := range r.File {
		clean := filepath.Clean(f.Name)
		if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		target := filepath.Join(dir, clean)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				_ = os.RemoveAll(dir)
				return "", fmt.Errorf("lineup: unzip %s: %w", f.Name, err)
			}
			continue
		}
		total += int64(f.UncompressedSize64)
		if total > maxZipBytes {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: suspect zip is larger than %d MiB unpacked", maxZipBytes>>20)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: unzip %s: %w", f.Name, err)
		}
		rc, err := f.Open()
		if err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: unzip %s: %w", f.Name, err)
		}
		w, err := os.Create(target)
		if err != nil {
			rc.Close()
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: unzip %s: %w", f.Name, err)
		}
		_, copyErr := io.Copy(w, io.LimitReader(rc, int64(f.UncompressedSize64)+1))
		rc.Close()
		closeErr := w.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: unzip %s failed", f.Name)
		}
	}
	return dir, nil
}

// repoPartRe matches one half of owner/name. GitHub allows letters, digits,
// dot, hyphen and underscore; anything else would be a path traversal or an
// option. "." and ".." are refused separately: they match the shape but are the
// one way a legal-looking name escapes its directory.
var repoPartRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// commitRe is the only commit a clone will check out: a lowercase hex object
// name, never an option or a ref name.
var commitRe = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// normaliseRepo turns owner/name or https://github.com/owner/name into the two
// parts. Anything else - a local path, file://, ssh, a URL with a port - is
// refused: a compare must clone a public GitHub repository and nothing on this
// machine or an internal network.
func normaliseRepo(raw string) (owner, name string, err error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, ".git")
	if strings.HasPrefix(raw, "https://github.com/") {
		raw = strings.TrimPrefix(raw, "https://github.com/")
	} else if strings.Contains(raw, "://") || strings.ContainsAny(raw, "@:\\") {
		return "", "", fmt.Errorf("lineup: repository must be owner/name or https://github.com/owner/name")
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("lineup: repository must be owner/name or https://github.com/owner/name")
	}
	for _, p := range parts {
		if !repoPartRe.MatchString(p) || p == "." || p == ".." {
			return "", "", fmt.Errorf("lineup: invalid repository name")
		}
	}
	return parts[0], parts[1], nil
}

// gitSafetyArgs keep a clone from running LFS filters or following symlinks
// into the comparison: an LFS repo would download gigabytes the decoder never
// reads, and a symlink could point a folder walk outside the clone.
var gitSafetyArgs = []string{
	"-c", "filter.lfs.required=false",
	"-c", "filter.lfs.smudge=",
	"-c", "filter.lfs.process=",
	"-c", "core.symlinks=false",
}

// gitEnv confines git to https and keeps it from prompting or fetching LFS
// bodies, so a clone can never use file:// or ssh.
func gitEnv() []string {
	return append(os.Environ(),
		"GIT_ALLOW_PROTOCOL=https",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/true",
		"GIT_LFS_SKIP_SMUDGE=1",
	)
}

// cloneRepo makes a shallow clone of a public GitHub repository into a temp
// dir. The clone is bounded by repoCloneTimeout and maxRepoBytes, polled while
// it runs, so a huge repository cannot fill the disk before the cap is checked;
// git's own error text is never returned, so a failed clone cannot be used to
// probe an internal service.
func cloneRepo(ctx context.Context, repo, commit string) (string, error) {
	owner, name, err := normaliseRepo(repo)
	if err != nil {
		return "", err
	}
	if commit != "" && !commitRe.MatchString(commit) {
		return "", fmt.Errorf("lineup: a commit must be 7-40 lowercase hex characters")
	}
	dir, err := os.MkdirTemp("", "sentinel-lineup-repo-*")
	if err != nil {
		return "", fmt.Errorf("lineup: temp dir: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, repoCloneTimeout)
	defer cancel()

	var overSize atomic.Bool
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if size, err := dirSize(dir); err == nil && size > maxRepoBytes {
					overSize.Store(true)
					cancel()
					return
				}
			}
		}
	}()

	args := append(append([]string{}, gitSafetyArgs...),
		"clone", "--depth", "1", "--single-branch", "--no-tags", "--filter=blob:limit=5m",
		"--", "https://github.com/"+owner+"/"+name+".git", dir)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = gitEnv()
	_, runErr := cmd.CombinedOutput()
	cancel()
	<-watchDone

	if overSize.Load() {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("lineup: clone of %s/%s is larger than %d MiB", owner, name, maxRepoBytes>>20)
	}
	if runErr != nil {
		_ = os.RemoveAll(dir)
		if ctx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("lineup: clone of %s/%s timed out after %s", owner, name, repoCloneTimeout)
		}
		return "", fmt.Errorf("lineup: clone of %s/%s failed: %v", owner, name, runErr)
	}

	if commit != "" {
		// Fetch the named commit only when it is not already at HEAD; a shallow
		// clone has no history to check out from.
		fetchArgs := append(append([]string{"-C", dir}, gitSafetyArgs...),
			"fetch", "--depth", "1", "--", "origin", commit)
		fetch := exec.CommandContext(ctx, "git", fetchArgs...)
		fetch.Env = gitEnv()
		if _, err := fetch.CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: clone of %s/%s does not offer commit %s", owner, name, commit)
		}
		checkout := exec.CommandContext(ctx, "git",
			append(append([]string{"-C", dir}, gitSafetyArgs...), "checkout", "--detach", commit, "--")...)
		checkout.Env = gitEnv()
		if _, err := checkout.CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("lineup: clone of %s/%s could not check out commit %s", owner, name, commit)
		}
	}
	return dir, nil
}

// rootIsCloneOf reports whether root is a clone whose origin is repo, so a
// Nightscope comparison of a folder that is already that repository's clone
// does not claim "both a folder and a repo were given".
func rootIsCloneOf(root, repo string) bool {
	owner, name, err := normaliseRepo(repo)
	if err != nil {
		return false
	}
	body, err := os.ReadFile(filepath.Join(root, ".git", "config"))
	if err != nil {
		return false
	}
	want := strings.ToLower(owner + "/" + name)
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		gotOwner, gotName, err := normaliseRepo(strings.TrimSpace(value))
		if err == nil && strings.ToLower(gotOwner+"/"+gotName) == want {
			return true
		}
	}
	return false
}

// gitHEAD reads the commit a folder or shallow clone is checked out at, so a
// report names the exact revision it compared even when the caller only passed
// a folder. An unreadable or non-git folder returns "".
func gitHEAD(ctx context.Context, dir string) string {
	cmd := exec.CommandContext(ctx, "git",
		append(append([]string{"-C", dir}, gitSafetyArgs...), "rev-parse", "HEAD")...)
	cmd.Env = gitEnv()
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	head := strings.ToLower(strings.TrimSpace(string(out)))
	if len(head) != 40 && len(head) != 64 {
		return ""
	}
	for i := range len(head) {
		if !(head[i] >= '0' && head[i] <= '9' || head[i] >= 'a' && head[i] <= 'f') {
			return ""
		}
	}
	return head
}

// dirSize sums the regular files under dir.
func dirSize(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total, err
}

// withinRoot joins a suspect path to its root, refusing anything that would
// walk out of it. An empty or "." path returns the root unchanged.
func withinRoot(root, path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return root
	}
	clean := filepath.Clean(path)
	if clean == "." || filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return root
	}
	return filepath.Join(root, clean)
}

// fetchedSteps names the URLs the flow walked, on both sides.
func fetchedSteps(flow []FlowStep, originals, suspects string) []string {
	out := make([]string, 0, len(flow)*2)
	for _, s := range flow {
		out = append(out, "original: "+originals+"/ ("+s.Name+")")
	}
	for _, s := range flow {
		out = append(out, "suspect: "+suspects+"/ ("+s.Name+")")
	}
	return out
}
