package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/store"
)

// The Maze status read answers one question the Maze screen cannot answer from
// its own draft: is what was published actually what Perimeter is serving, do the
// app's files leak a trap, and what did real readers do? Every number comes from
// the gateway's own /clients and /status, the bundle on disk, or the repo's git
// index; nothing is estimated.
type mazeStatusAPI struct {
	st       *store.Store
	bridge   *perimeterBridge
	appByID  func(w http.ResponseWriter, r *http.Request, id int64) (store.App, bool)
	writeErr func(w http.ResponseWriter, status int, err error)
}

// mazeStatus is GET /api/maze/status and the MCP maze_status answer.
type mazeStatus struct {
	Perimeter mazePerimeterPart `json:"perimeter"`
	Published *mazePublished    `json:"published"`
	Repo      mazeRepoPart      `json:"repo"`
	Served    []mazeServedCheck `json:"served"`
	Results   mazeResults       `json:"results"`
}

// mazePerimeterPart is the gateway in front of the app, as it answers now.
type mazePerimeterPart struct {
	Connected       bool   `json:"connected"`
	PublicURL       string `json:"publicUrl"`
	ServingSignedAt string `json:"servingSignedAt,omitempty"`
	Match           bool   `json:"match"`
}

// mazePublished is the bundle Vantage signed for this app.
type mazePublished struct {
	SignedAt string `json:"signedAt"`
	AgeDays  int    `json:"ageDays"`
	Honest   int    `json:"honest"`
	Traps    int    `json:"traps"`
}

// mazeLeak is one trackable trap value found in a tracked file.
type mazeLeak struct {
	File string `json:"file"`
	Line int    `json:"line"`
	What string `json:"what"`
}

// mazeRepoPart is the leak check over the app's git index.
type mazeRepoPart struct {
	Checked         bool       `json:"checked"`
	Complete        bool       `json:"complete"`
	Reason          string     `json:"reason,omitempty"`
	Leaks           []mazeLeak `json:"leaks"`
	SentinelIgnored bool       `json:"sentinelIgnored"`
}

// mazeServedCheck is one honest file fetched through the protected public URL.
type mazeServedCheck struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	OK     bool   `json:"ok"`
}

// mazeResults is what real sessions did, from Perimeter's client rows.
type mazeResults struct {
	HonestReads     int    `json:"honestReads"`
	TrapsServed     int    `json:"trapsServed"`
	FlaggedSessions int    `json:"flaggedSessions"`
	Since           string `json:"since"`
}

// mazeSelftestHeader is Perimeter's self-test header. A probe carries a nonce so
// the gateway scores it without counting it as a copier or a real reader.
const mazeSelftestHeader = "X-Sentinel-Selftest"

// handleStatus answers GET /api/maze/status?appId=.
func (a *mazeStatusAPI) handleStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("appId")), 10, 64)
	if err != nil || id <= 0 {
		a.writeErr(w, http.StatusBadRequest, errors.New("appId is required"))
		return
	}
	app, ok := a.appByID(w, r, id)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, a.status(r.Context(), app))
}

// status builds one answer. Probe and gateway failures degrade the answer
// instead of failing the screen: the published bundle and the repo check are
// still useful when Perimeter is down.
func (a *mazeStatusAPI) status(ctx context.Context, app store.App) mazeStatus {
	out := mazeStatus{
		Repo:    mazeRepoPart{Leaks: []mazeLeak{}},
		Served:  []mazeServedCheck{},
		Results: mazeResults{},
	}
	published, hasPublished := publishedMazeBundle(app)
	if hasPublished {
		out.Published = &mazePublished{
			SignedAt: mazeBundleSignedAt(published),
			AgeDays:  mazeBundleAgeDays(published, time.Now()),
			Honest:   len(published.Files),
			Traps:    len(published.Decoys),
		}
	}

	target, hasTarget := a.targetFor(ctx, app)
	var (
		status     perimeterStatus
		connected  bool
		publicURL  string
		servingSig string
	)
	if hasTarget {
		publicURL = mazePublicURL(strings.TrimSpace(target.PublicURL))
		if client, err := a.bridge.clientFor(target); err == nil {
			callCtx, cancel := context.WithTimeout(ctx, perimeterAdminTimeout)
			err = client.jsonCall(callCtx, "GET", "/status", nil, &status)
			cancel()
			if err == nil {
				connected = true
				a.bridge.cacheStatus(app.ID, status)
				servingSig = strings.TrimSpace(status.Bundle.Signature)
				if publicURL == "" {
					publicURL = mazePublicURL(strings.TrimSpace(status.PublicURL))
				}
				out.Results = a.results(ctx, client)
			}
		}
	}
	out.Perimeter = mazePerimeterPart{
		Connected:       connected,
		PublicURL:       publicURL,
		ServingSignedAt: strings.TrimSpace(status.Bundle.SignedAt),
		Match:           hasPublished && servingSig != "" && servingSig == published.Signature,
	}

	out.Repo = scanMazeRepo(ctx, app.Root, published, hasPublished)

	if connected && publicURL != "" && hasTarget {
		out.Served = a.served(ctx, target, publicURL, published, hasPublished)
	}
	return out
}

// mazePublicURL accepts a configured public/protected address: a plain http(s)
// URL with a host. It is the address the operator put in Perimeter, so even a
// local one is theirs to name; only a malformed value is dropped.
func mazePublicURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return raw
}

// mazeReachableAppURL accepts an app's own address as the canonical home only
// when a reader outside this machine could use it. A loopback or private host is
// the upstream's shape, not a public address, and naming it in an honest file
// would both mislead the reader and disclose the network.
func mazeReachableAppURL(raw string) string {
	raw = mazePublicURL(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return ""
		}
		return raw
	}
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "local" || strings.HasSuffix(host, ".local") ||
		host == "internal" || strings.HasSuffix(host, ".internal") ||
		host == "lan" || strings.HasSuffix(host, ".lan") ||
		strings.HasSuffix(host, ".home.arpa") {
		return ""
	}
	return raw
}

// firstPublicURL returns the first candidate that is a configured public or
// protected address, and an empty string when none is.
func firstPublicURL(candidates ...string) string {
	for _, raw := range candidates {
		if u := mazePublicURL(raw); u != "" {
			return u
		}
	}
	return ""
}

// targetFor resolves the gateway in front of an app: its saved remote target,
// else the implicit local gateway when it fronts this app by name.
func (a *mazeStatusAPI) targetFor(ctx context.Context, app store.App) (store.PerimeterTarget, bool) {
	if t, ok, err := a.st.PerimeterTargetForApp(ctx, app.ID); err == nil && ok && strings.TrimSpace(t.AdminURL) != "" {
		return t, true
	}
	if ep, ok := a.bridge.localTarget(); ok && ep.AppID == app.ID {
		return ep, true
	}
	return store.PerimeterTarget{}, false
}

// mazeClientRow is the part of one gateway client row Maze reads. It is a local
// shape so the status read does not depend on the wider client API, and so the
// three counters the screen shows are obvious.
type mazeClientRow struct {
	State           string `json:"state"`
	Level           int    `json:"level"`
	HonestReads     int    `json:"honestReads"`
	DecoysServed    int    `json:"decoysServed"`
	FlaggedSessions int    `json:"flaggedSessions"`
	FirstSeen       string `json:"firstSeen"`
}

// mazeClients is GET /clients?all=1 as the status read parses it.
type mazeClients struct {
	Clients []mazeClientRow `json:"clients"`
}

// results reads the gateway's own client rows. A self-test client is skipped:
// the checks this screen runs must not appear as readers or copiers.
func (a *mazeStatusAPI) results(ctx context.Context, client *perimeterClient) mazeResults {
	callCtx, cancel := context.WithTimeout(ctx, perimeterAdminTimeout)
	defer cancel()
	var cl mazeClients
	if err := client.jsonCall(callCtx, "GET", "/clients?window=7d&all=1", nil, &cl); err != nil {
		return mazeResults{}
	}
	return mazeResultsFromClients(cl)
}

// mazeResultsFromClients aggregates the gateway's grouped client rows: decoys
// served (not marks, which also count the honest-file reference), honest reads,
// and sessions that crossed level 1. A self-test row is skipped so the screen's
// own checks never appear in the numbers.
func mazeResultsFromClients(cl mazeClients) mazeResults {
	out := mazeResults{}
	var since time.Time
	for _, c := range cl.Clients {
		if c.State == "selftest" {
			continue
		}
		out.HonestReads += c.HonestReads
		out.TrapsServed += c.DecoysServed
		out.FlaggedSessions += c.FlaggedSessions
		if at, err := time.Parse(time.RFC3339, c.FirstSeen); err == nil && (since.IsZero() || at.Before(since)) {
			since = at
		}
	}
	if !since.IsZero() {
		out.Since = since.UTC().Format(time.RFC3339)
	}
	return out
}

// served probes the honest files through the protected public URL. The nonce
// comes from the gateway's admin API and rides on every probe, so the checks
// score like any request but never become reputation or a counted reader. If a
// nonce cannot be minted the probe is skipped rather than sent unscored.
func (a *mazeStatusAPI) served(ctx context.Context, target store.PerimeterTarget, publicURL string, published maze.Bundle, hasPublished bool) []mazeServedCheck {
	client, err := a.bridge.clientFor(target)
	if err != nil {
		return []mazeServedCheck{}
	}
	callCtx, cancel := context.WithTimeout(ctx, perimeterAdminTimeout)
	var nonce struct {
		Nonce string `json:"nonce"`
	}
	err = client.jsonCall(callCtx, "POST", "/selftest/nonce", nil, &nonce)
	cancel()
	if err != nil || nonce.Nonce == "" {
		return []mazeServedCheck{}
	}

	names := []string{"AGENTS.md", "llms.txt", "robots.txt"}
	if hasPublished && len(published.Files) > 0 {
		names = names[:0]
		for name := range published.Files {
			names = append(names, name)
		}
		sort.SliceStable(names, func(i, j int) bool {
			return mazeFileOrder(names[i]) < mazeFileOrder(names[j])
		})
	}

	out := make([]mazeServedCheck, len(names))
	var wg sync.WaitGroup
	httpClient := &http.Client{Timeout: 4 * time.Second}
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			path := "/" + strings.ToLower(strings.TrimPrefix(name, "/"))
			out[i] = mazeServedCheck{Path: path}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, mazeJoinURL(publicURL, path), nil)
			if err != nil {
				return
			}
			req.Header.Set(mazeSelftestHeader, nonce.Nonce)
			res, err := httpClient.Do(req)
			if err != nil {
				return
			}
			defer res.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
			out[i].Status = res.StatusCode
			out[i].OK = res.StatusCode == http.StatusOK && len(body) > 0
		}(i, name)
	}
	wg.Wait()
	return out
}

// mazeFileOrder keeps the served list in the order a reader asks for the files.
func mazeFileOrder(name string) int {
	switch strings.ToLower(name) {
	case "agents.md":
		return 0
	case "llms.txt":
		return 1
	case "robots.txt":
		return 2
	}
	return 3
}

// mazePublicHome is the canonical address the honest files name: the protected
// public URL when Perimeter is configured for the app, never the private
// upstream. A saved target's address wins; a cached gateway status is next; the
// app's own URL is only usable when it is a real public address. When none is,
// the answer is empty and the honest files say there is no public address yet.
func mazePublicHome(ctx context.Context, st *store.Store, bridge *perimeterBridge, app store.App) string {
	var protected []string
	if t, ok, err := st.PerimeterTargetForApp(ctx, app.ID); err == nil && ok && strings.TrimSpace(t.PublicURL) != "" {
		protected = append(protected, t.PublicURL)
	}
	if s, ok := bridge.cachedStatus(app.ID); ok && strings.TrimSpace(s.PublicURL) != "" {
		protected = append(protected, s.PublicURL)
	}
	if u := firstPublicURL(protected...); u != "" {
		return u
	}
	return mazeReachableAppURL(app.URL)
}

// mazeFallbackSentence names why a draft came from templates. A model that
// answered and was rejected is not "no answer", and a truncated retry is its own
// case; the screen should say which one happened.
func mazeFallbackSentence(err error) string {
	var truncated *ai.TruncatedError
	switch {
	case errors.As(err, &truncated):
		return "The model ran out of room to answer, so this draft came from Sentinel's templates."
	case errors.Is(err, maze.ErrNoUsableDecoys):
		return "The model's decoys did not pass Sentinel's checks, so this draft came from Sentinel's templates."
	default:
		return "The model did not answer, so this draft came from Sentinel's templates."
	}
}

// publishedMazeBundle loads and verifies the app's signed bundle. It never
// creates a signing key: a status read must not write one into the user's home.
func publishedMazeBundle(app store.App) (maze.Bundle, bool) {
	path := filepath.Join(filepath.Dir(maze.KeyPath()), "maze", bundleFileName(app.Name, app.ID)+".bundle.json")
	b, err := maze.Load(path)
	if err != nil {
		return maze.Bundle{}, false
	}
	key, err := maze.LoadKey()
	if err != nil {
		return maze.Bundle{}, false
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return maze.Bundle{}, false
	}
	if err := maze.VerifyBundle(b, pub); err != nil {
		return maze.Bundle{}, false
	}
	return b, true
}

// mazeBundleSignedAt is the moment the bundle was signed. Bundles published
// before the field existed carry only their rotation day, which is still a true
// date; an empty bundle has no date at all.
func mazeBundleSignedAt(b maze.Bundle) string {
	if at, err := time.Parse(time.RFC3339, strings.TrimSpace(b.SignedAt)); err == nil {
		return at.UTC().Format(time.RFC3339)
	}
	if day, err := time.Parse("2006-01-02", strings.TrimSpace(b.Rotation)); err == nil {
		return day.UTC().Format(time.RFC3339)
	}
	return ""
}

// mazeBundleAgeDays is how long the published bundle has been live.
func mazeBundleAgeDays(b maze.Bundle, now time.Time) int {
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(b.SignedAt))
	if err != nil {
		at, err = time.Parse("2006-01-02", strings.TrimSpace(b.Rotation))
	}
	if err != nil {
		return 0
	}
	days := int(now.UTC().Sub(at.UTC()).Hours() / 24)
	if days < 0 {
		return 0
	}
	return days
}

// Bounds on one repo check. They are variables so a test can prove the partial
// answer without creating 5000 files or 64 MiB of text.
var (
	mazeScanMaxFiles = 5000
	mazeScanMaxTotal = int64(64 << 20)
)

// scanMazeRepo checks every file the app's git index tracks for trap routes, the
// bundle's canary values, and hidden Unicode. `.sentinel` is reported as ignored
// when the repo's own ignore rules cover it, so a published bundle or a signing
// key is never committed by accident. It reads regular files only: a symlink is
// skipped, never followed, so a link cannot pull an unrelated file into the
// answer. A scan stopped by its file or byte budget says so in Complete and
// Reason instead of reporting a partial answer as clean.
func scanMazeRepo(ctx context.Context, root string, published maze.Bundle, hasPublished bool) mazeRepoPart {
	root = strings.TrimSpace(root)
	out := mazeRepoPart{Checked: false, Complete: false, Leaks: []mazeLeak{}}
	if root == "" {
		out.Reason = "This app has no source folder to check."
		return out
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		out.Reason = "The app's source folder could not be read."
		return out
	}
	if !gitWorkTree(ctx, root) {
		out.Reason = "The app's folder is not a git repository, so there is no list of files to check."
		return out
	}
	out.Checked = true
	out.SentinelIgnored = gitCheckIgnore(ctx, root, ".sentinel")

	files, err := gitTrackedFiles(ctx, root)
	if err != nil {
		out.Reason = "The list of files in the app's repository could not be read, so the check is incomplete."
		return out
	}
	needles := mazeLeakNeedles(published, hasPublished)
	const (
		maxFileSize = 1 << 20
		maxLeaks    = 100
	)
	fileBudget := mazeScanMaxFiles
	var scanned int64
	for _, rel := range files {
		if fileBudget <= 0 {
			out.Reason = fmt.Sprintf("Only the first %d files were checked; the rest of the app's files were not read.", mazeScanMaxFiles)
			return out
		}
		if scanned >= mazeScanMaxTotal {
			out.Reason = fmt.Sprintf("The check stopped after reading %d MiB; the rest of the app's files were not read.", mazeScanMaxTotal>>20)
			return out
		}
		fileBudget--
		full := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > maxFileSize {
			continue
		}
		body, err := os.ReadFile(full)
		if err != nil || looksBinary(body) {
			continue
		}
		scanned += int64(len(body))
		for lineNo, line := range strings.Split(string(body), "\n") {
			for _, n := range needles {
				if strings.Contains(line, n.what) {
					out.Leaks = append(out.Leaks, mazeLeak{File: rel, Line: lineNo + 1, What: n.label})
					if len(out.Leaks) >= maxLeaks {
						break
					}
				}
			}
			if len(out.Leaks) >= maxLeaks {
				break
			}
			if r, hidden := hiddenUnicode(line); hidden {
				out.Leaks = append(out.Leaks, mazeLeak{File: rel, Line: lineNo + 1, What: fmt.Sprintf("hidden Unicode %U", r)})
			}
		}
		if len(out.Leaks) >= maxLeaks {
			out.Reason = fmt.Sprintf("The check stopped after %d problems; the rest of the app's files were not read.", maxLeaks)
			return out
		}
	}
	out.Complete = true
	return out
}

// mazeNeedle is one value that must never appear in a published repo.
type mazeNeedle struct {
	what  string // substring to find
	label string // what the leak row says
}

// mazeLeakNeedles lists every trap route and canary the published bundle owns.
func mazeLeakNeedles(b maze.Bundle, hasPublished bool) []mazeNeedle {
	if !hasPublished {
		return nil
	}
	out := make([]mazeNeedle, 0, len(b.Decoys)*2)
	for _, d := range b.Decoys {
		if route := strings.TrimSpace(d.Route); len(route) >= 4 {
			out = append(out, mazeNeedle{what: route, label: "trap route " + route})
		}
		if canary := strings.TrimSpace(d.Canary); len(canary) >= 6 {
			out = append(out, mazeNeedle{what: canary, label: "trap canary " + canary})
		}
	}
	return out
}

// looksBinary reports a file a text scan cannot judge: a NUL byte in its head.
func looksBinary(body []byte) bool {
	if len(body) > 8000 {
		body = body[:8000]
	}
	for _, b := range body {
		if b == 0 {
			return true
		}
	}
	return false
}

// hiddenUnicode finds the first character that has no visible width or that can
// reorder text. The Maze rule is that nothing hides from a person, and a repo
// that carries one of these is worth showing before it ships.
func hiddenUnicode(line string) (rune, bool) {
	for _, r := range line {
		switch {
		case r == '\u00ad', r == '\u061c', r == '\u180e', r == '\ufeff':
			return r, true
		case r >= '\u200b' && r <= '\u200f':
			return r, true
		case r >= '\u202a' && r <= '\u202e':
			return r, true
		case r >= '\u2060' && r <= '\u2064':
			return r, true
		case r >= '\u2066' && r <= '\u2069':
			return r, true
		case r >= '\ufff9' && r <= '\ufffb':
			return r, true
		case r >= 0xe0000 && r <= 0xe007f:
			return r, true
		}
	}
	return 0, false
}

// gitWorkTree reports whether root is inside a git work tree.
func gitWorkTree(parent context.Context, root string) bool {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--is-inside-work-tree").Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// gitCheckIgnore reports whether the repo's ignore rules cover path. The
// trailing-slash form is checked too: a `.sentinel/` pattern (the common shape)
// does not match the bare path when that directory does not exist yet.
func gitCheckIgnore(parent context.Context, root, path string) bool {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	for _, candidate := range []string{path, strings.TrimSuffix(path, "/") + "/"} {
		if exec.CommandContext(ctx, "git", "-C", root, "check-ignore", "--quiet", "--", candidate).Run() == nil {
			return true
		}
	}
	return false
}

// gitTrackedFiles lists the files in the index, NUL separated so a name with a
// newline or a space survives.
func gitTrackedFiles(parent context.Context, root string) ([]string, error) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		return nil, err
	}
	parts := strings.Split(string(out), "\x00")
	files := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			files = append(files, p)
		}
	}
	return files, nil
}

// mazeJoinURL is kept next to the probe so a base URL with or without a trailing
// slash joins the same way.
func mazeJoinURL(base, path string) string {
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(path, "/")
	return u.String()
}
