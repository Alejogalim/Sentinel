package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// defaultNucleusURL is where Nucleus listens unless $SENTINEL_NUCLEUS_URL says
// otherwise. It is local: the radar reads this install's store.
const defaultNucleusURL = "http://127.0.0.1:7700"

// cloneTimeout bounds a shallow clone. A repo that has not arrived in two
// minutes is either huge or unreachable, and the screen can say so.
const cloneTimeout = 2 * time.Minute

// repoPart matches one half of owner/name. GitHub allows letters, digits, dot,
// hyphen and underscore; anything else would be a path traversal or worse.
var repoPart = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// validRepoName checks an owner/name pair before it is used as a path or
// handed to git. "." and ".." are refused even though they match: they are the
// one way a legal-looking name escapes its directory.
func validRepoName(repo string) error {
	repo = strings.TrimSpace(repo)
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return fmt.Errorf("repo must be owner/name, got %q", repo)
	}
	for _, p := range parts {
		if !repoPart.MatchString(p) || p == "." || p == ".." {
			return fmt.Errorf("invalid repo name %q", repo)
		}
	}
	return nil
}

// validWebhookURL is what may be stored as the alert target: http(s) only, so a
// settings write cannot be turned into a file: or gopher: request.
func validWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("webhook URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("webhook URL must be http or https")
	}
	if u.Host == "" {
		return errors.New("webhook URL needs a host")
	}
	return nil
}

// gitSafeArgs keep a clone from running LFS filters or following symlinks into
// the comparison: an LFS repo would download gigabytes the radar never reads,
// and a symlink could point a folder walk outside the clone.
var gitSafeArgs = []string{
	"-c", "filter.lfs.required=false",
	"-c", "filter.lfs.smudge=",
	"-c", "filter.lfs.process=",
	"-c", "core.symlinks=false",
}

// cloneLocks serialises clones of the same repo. Two "Open in Lineup" presses
// would otherwise both remove and re-fetch one directory.
var (
	cloneLocksMu sync.Mutex
	cloneLocks   = map[string]*sync.Mutex{}
)

func cloneLock(dir string) *sync.Mutex {
	cloneLocksMu.Lock()
	defer cloneLocksMu.Unlock()
	mu, ok := cloneLocks[dir]
	if !ok {
		mu = &sync.Mutex{}
		cloneLocks[dir] = mu
	}
	return mu
}

// cloneSuspect makes (or refreshes) a shallow clone of repo and returns its
// folder. git is invoked with an argument vector, never a shell, so a repo name
// can never become a command.
func cloneSuspect(ctx context.Context, repo string) (string, error) {
	if err := validRepoName(repo); err != nil {
		return "", err
	}
	parts := strings.Split(repo, "/")
	// "__" cannot appear in a valid part, so two repos can never share a folder.
	dir := filepath.Join(nightscopeDataDir(), "nightscope", "clones", parts[0]+"__"+parts[1])

	lock := cloneLock(dir)
	lock.Lock()
	defer lock.Unlock()

	ctx, cancel := context.WithTimeout(ctx, cloneTimeout)
	defer cancel()

	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		// Refresh rather than re-clone: one fetch of one commit is cheap, and a
		// stale copy is what Lineup would compare against.
		fetch := exec.CommandContext(ctx, "git", append(append([]string{"-C", dir}, gitSafeArgs...),
			"fetch", "--depth", "1", "origin", "HEAD")...)
		fetch.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
		if out, err := fetch.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git fetch %s: %v: %s", repo, err, oneLineOutput(out))
		}
		reset := exec.CommandContext(ctx, "git", append(append([]string{"-C", dir}, gitSafeArgs...),
			"reset", "--hard", "FETCH_HEAD")...)
		reset.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
		if out, err := reset.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git reset %s: %v: %s", repo, err, oneLineOutput(out))
		}
		return dir, nil
	}

	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", fmt.Errorf("clone folder: %w", err)
	}
	// A half-written clone from an interrupted run must not become the copy a
	// comparison reads.
	_ = os.RemoveAll(dir)

	// A blob limit keeps a vendored monorepo from filling the disk: Lineup reads
	// source, and a 200 MB media blob is not source.
	clone := exec.CommandContext(ctx, "git", append(append([]string{}, gitSafeArgs...),
		"clone", "--depth", "1", "--single-branch", "--filter=blob:limit=5m",
		"https://github.com/"+repo+".git", dir)...)
	clone.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	if out, err := clone.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git clone %s: %v: %s", repo, err, oneLineOutput(out))
	}
	return dir, nil
}

// nightscopeDataDir follows the store's convention: $SENTINEL_DATA_DIR else the
// database's directory, so clones move with the database.
func nightscopeDataDir() string {
	if d := strings.TrimSpace(os.Getenv("SENTINEL_DATA_DIR")); d != "" {
		return d
	}
	return filepath.Dir(store.DefaultPath())
}

// oneLineOutput flattens git's output to something a UI can show.
func oneLineOutput(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 240 {
		return s[:240] + "…"
	}
	return s
}

// oneLineJSON reads a proxy answer's error field, falling back to the body.
func oneLineJSON(b []byte) string {
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b, &body); err == nil && body.Error != "" {
		return body.Error
	}
	return oneLineOutput(b)
}
