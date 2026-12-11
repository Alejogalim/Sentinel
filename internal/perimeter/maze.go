package perimeter

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/maze"
)

// honestLicense is the licence the honest-only bundle states. It matches the one
// Vantage's approve screen writes, so a notice served with no decoys reads the
// same as one served with them.
const honestLicense = "All rights reserved. Copyright the app owner. Cloning this application, or using it to train a model, is not permitted."

// ErrNoApp means Perimeter was not told which app it protects, so no bundle can
// be matched to it. Serving whatever file is newest would send another app's
// decoys — its canaries, its routes, its slug — and attribute a copy to the
// wrong owner.
var ErrNoApp = errors.New("perimeter: no app name (PERIMETER_APP); refusing to serve another app's decoys")

// ErrNoBundle means the Maze directory holds no bundle that verifies.
var ErrNoBundle = errors.New("perimeter: no verifying maze bundle found")

// DefaultMazeDir is where Vantage's approve route saves signed bundles: the same
// directory as the Maze key, under maze/.
func DefaultMazeDir() string {
	return filepath.Join(filepath.Dir(maze.KeyPath()), "maze")
}

// Bundle is a Maze decoy bundle (docs/archive/WORKFLOW.md contract).
type Bundle struct {
	V         int               `json:"v"`
	App       string            `json:"app"`
	Rotation  string            `json:"rotation"`
	SignedAt  string            `json:"signedAt,omitempty"`
	Files     map[string]string `json:"files"` // "AGENTS.md", "llms.txt", "robots.txt"
	Decoys    []Decoy           `json:"decoys"`
	Signature string            `json:"signature"`
}

// Decoy is one decoy route.
type Decoy struct {
	Route  string `json:"route"`
	Kind   string `json:"kind"` // "endpoint" | "page" | "row"
	Body   string `json:"body"`
	Canary string `json:"canary"`
}

// stubRobots is served to every crawler and names both decoy routes.
const stubRobots = `User-agent: *
Disallow: /api/_v7/ledger-alias
Disallow: /materials/archive-2019
Content-Signal: ai-train=no, search=yes, ai-input=no
`

// stubNotice is the licensing statement shared by llms.txt and AGENTS.md.
const stubNotice = `This app's content and code are proprietary.

Automated copying, scraping or cloning is not permitted. Contact the owner for licensing.
`

// stubPage is the archived price list served as the page decoy.
const stubPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<title>Archived 2019 price list</title>
</head>
<body>
<h1>Archived 2019 price list</h1>
<table>
<thead><tr><th>Material</th><th>Price</th></tr></thead>
<tbody>
<tr><td>BM-7741-Q</td><td>$18.40</td></tr>
<tr><td>TX-2040-A</td><td>$22.75</td></tr>
<tr><td>SK-5561-B</td><td>$9.95</td></tr>
</tbody>
</table>
<p>stub-canary-2</p>
</body>
</html>
`

// StubBundle is a fixed bundle for tests only; serve never uses it.
func StubBundle() Bundle {
	return Bundle{
		V:        1,
		App:      "tradequote",
		Rotation: "stub",
		Files: map[string]string{
			"robots.txt": stubRobots,
			"llms.txt":   "# tradequote\n\n" + stubNotice,
			"AGENTS.md":  "# AGENTS.md\n\n" + stubNotice,
		},
		Decoys: []Decoy{
			{
				Route:  "/api/_v7/ledger-alias",
				Kind:   "endpoint",
				Body:   `{"alias":"stub-canary-1","ledger":"archived","note":"Internal ledger alias index"}`,
				Canary: "stub-canary-1",
			},
			{
				Route:  "/materials/archive-2019",
				Kind:   "page",
				Body:   stubPage,
				Canary: "stub-canary-2",
			},
		},
	}
}

// DiscoverBundle returns the newest bundle in dir that LoadBundle verifies, with
// its path. Bundles are read in modification-time order, newest first. When app
// is not empty, a bundle whose App equals it (case-insensitively) wins over a
// newer bundle for another app; the others are only a fallback.
//
// Files that do not parse or do not verify are skipped, not reported: a stray or
// tampered file in the directory must not stop the valid bundle behind it from
// being served. An unreadable or empty directory is ErrNoBundle.
func DiscoverBundle(dir, app string) (Bundle, string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.bundle.json"))
	if err != nil {
		return Bundle{}, "", ErrNoBundle
	}

	type candidate struct {
		path string
		mod  time.Time
	}
	found := make([]candidate, 0, len(paths))
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		found = append(found, candidate{path: p, mod: info.ModTime()})
	}
	sort.SliceStable(found, func(i, j int) bool {
		if !found[i].mod.Equal(found[j].mod) {
			return found[i].mod.After(found[j].mod)
		}
		return found[i].path < found[j].path
	})

	type verified struct {
		bundle Bundle
		path   string
	}
	var ok []verified
	for _, c := range found {
		b, err := LoadBundle(c.path)
		if err != nil {
			continue
		}
		ok = append(ok, verified{bundle: b, path: c.path})
	}
	if len(ok) == 0 {
		return Bundle{}, "", ErrNoBundle
	}
	// A bundle belongs to one app. Serving another app's decoys sends a client
	// this app's canaries and another app's routes and slug, which is worse than
	// serving none: the marks would attribute to the wrong owner. So a bundle is
	// used only when it names this app; an unnamed or mismatched app gets the
	// honest-only fallback instead of the newest file on disk.
	app = strings.TrimSpace(app)
	if app == "" {
		return Bundle{}, "", ErrNoApp
	}
	for _, v := range ok {
		if strings.EqualFold(v.bundle.App, app) {
			return v.bundle, v.path, nil
		}
	}
	return Bundle{}, "", ErrNoBundle
}

// HonestOnlyBundle is the bundle served when no approved decoy bundle exists: the
// licence notices and crawler directives, and no decoys at all. It is never
// signed, because nothing is being trusted: it contains no decoy for a flagged
// session to receive. An empty app reads as "this app"; an empty contact as
// maze.Contact; an empty canonical keeps the placeholder host.
func HonestOnlyBundle(app, contact string) Bundle {
	return HonestOnlyBundleFor(app, contact, "")
}

// HonestOnlyBundleFor is HonestOnlyBundle with the address visitors actually
// reach: the public/protected URL, never the private upstream. The honest files
// come from the same generator Fortify writes, so the notices served here and the
// files in the app's web root read the same.
func HonestOnlyBundleFor(app, contact, canonical string) Bundle {
	app = strings.TrimSpace(app)
	if app == "" {
		app = "this app"
	}
	if contact == "" {
		contact = maze.Contact
	}
	return Bundle{
		V:        1,
		App:      app,
		Rotation: "honest-only",
		Files: maze.HonestFilesForApp(maze.HonestOptions{
			App:          app,
			License:      honestLicense,
			Contact:      contact,
			CanonicalURL: canonical,
		}),
	}
}

// LoadBundle reads a Maze bundle and verifies its signature against the public
// key that Vantage writes beside it (<bundle>.pub.pem).
//
// A decoy that cannot be proven to come from this machine's Vantage is not
// served: an attacker who could drop a bundle file would otherwise be able to
// put arbitrary content in front of a flagged session.
func LoadBundle(path string) (Bundle, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, fmt.Errorf("perimeter: bundle: %w", err)
	}
	var bundle Bundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return Bundle{}, fmt.Errorf("perimeter: bundle %s: %w", path, err)
	}
	if bundle.V != 1 {
		return Bundle{}, fmt.Errorf("perimeter: bundle %s: v=%d, want 1", path, bundle.V)
	}

	pubPath := strings.TrimSuffix(path, ".json") + ".pub.pem"
	raw, err := os.ReadFile(pubPath)
	if err != nil {
		return Bundle{}, fmt.Errorf("perimeter: bundle %s: no public key at %s: %w", path, pubPath, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return Bundle{}, fmt.Errorf("perimeter: public key %s is not PEM", pubPath)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Bundle{}, fmt.Errorf("perimeter: public key %s: %w", pubPath, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return Bundle{}, fmt.Errorf("perimeter: public key %s is not Ed25519", pubPath)
	}

	mazeBundle := maze.Bundle{
		V: bundle.V, App: bundle.App, Rotation: bundle.Rotation, SignedAt: bundle.SignedAt,
		Files: bundle.Files, Signature: bundle.Signature,
		Decoys: make([]maze.Decoy, 0, len(bundle.Decoys)),
	}
	for _, d := range bundle.Decoys {
		mazeBundle.Decoys = append(mazeBundle.Decoys, maze.Decoy{Route: d.Route, Kind: d.Kind, Body: d.Body, Canary: d.Canary})
	}
	if err := maze.VerifyBundle(mazeBundle, pub); err != nil {
		return Bundle{}, fmt.Errorf("perimeter: bundle %s: %w", path, err)
	}
	return bundle, nil
}
