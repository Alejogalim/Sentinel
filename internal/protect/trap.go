package protect

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/maze"
)

// TrapDir is the folder inside an app that holds the published trap content. It
// is git-ignored on purpose: the repo is public, and a decoy body carries a
// canary, so committing it would hand a copier the marks we later search for.
const TrapDir = ".sentinel"

// TrapFileName and TrapSigName are the two files WriteTrap produces and the
// generated middleware reads.
const (
	TrapFileName = "trap.json"
	TrapSigName  = "trap.json.sig"
)

// TrapFile is the published trap content: decoys every Route below Prefix,
// signed with the install's Maze key so the app cannot be made to serve content
// somebody else wrote.
type TrapFile struct {
	V        int          `json:"v"` // 1
	App      string       `json:"app"`
	Prefix   string       `json:"prefix"`
	Rotation string       `json:"rotation"`
	Decoys   []maze.Decoy `json:"decoys"` // every Route is below Prefix
}

// DraftTrap drafts decoys under the trap prefix, then lints the whole bundle they
// would become and returns the problems, blocking ones included.
//
// The decoys are drafted through maze.Draft so they are grounded in a real route
// list — here, the prefix itself, which is the only route the trap answers. A nil
// client takes Maze's template path, so the feature works offline and in tests.
// Anything the draft places outside the prefix is dropped: a decoy above the
// prefix would be served by nobody, and would shadow a real path if it landed on
// one.
//
// now dates the rotation. It is a parameter rather than a call to time.Now so a
// test can pin the file bytes.
func DraftTrap(ctx context.Context, client ai.Client, app App, s Settings, canaries []string, now time.Time) (TrapFile, []maze.Problem, error) {
	prefix := strings.TrimSpace(s.TrapPrefix)
	if prefix == "" {
		return TrapFile{}, nil, fmt.Errorf("protect: a trap needs a prefix; generate one with TrapPrefixFor")
	}
	if !ValidTrapPrefix(prefix) {
		return TrapFile{}, nil, fmt.Errorf("protect: trap prefix %q must be / then [a-z0-9/-]", prefix)
	}
	if len(canaries) == 0 {
		return TrapFile{}, nil, fmt.Errorf("protect: a trap needs at least one canary to carry")
	}

	b, err := maze.Draft(ctx, client, app.Name, []maze.Route{{Method: "GET", Path: prefix, Kind: maze.RouteAPI}}, canaries)
	if err != nil {
		return TrapFile{}, nil, err
	}

	t := TrapFile{
		V:        1,
		App:      app.Name,
		Prefix:   prefix,
		Rotation: maze.RotationDate(now),
	}
	for _, d := range b.Decoys {
		if !underPrefix(d.Route, prefix) {
			continue
		}
		t.Decoys = append(t.Decoys, d)
	}

	// Lint runs on the bundle the publish would produce, honest files included:
	// a trap is published into an app that also shows the licence, and both are
	// gated by the same rules.
	problems := maze.Lint(maze.Bundle{
		V:        1,
		App:      app.Name,
		Rotation: t.Rotation,
		Files: maze.HonestFilesForApp(maze.HonestOptions{
			App:          app.Name,
			License:      settingsLicense(s),
			Contact:      settingsContact(s),
			CanonicalURL: settingsCanonical(s, app),
			TrapPrefix:   prefix,
		}),
		Decoys: t.Decoys,
	})
	return t, problems, nil
}

// underPrefix reports whether route is inside prefix (and not the prefix' index
// itself, which the middleware answers with its own listing).
func underPrefix(route, prefix string) bool {
	prefix = strings.TrimRight(prefix, "/")
	if route == prefix || route == prefix+"/" {
		return true
	}
	return strings.HasPrefix(route, prefix+"/")
}

// trapBytes is the canonical form of a trap file: indented JSON with one trailing
// newline. The signature is over exactly these bytes, so a verifier never has to
// re-serialise anything and cannot disagree with the writer about whitespace.
func trapBytes(t TrapFile) ([]byte, error) {
	raw, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("protect: encode trap: %w", err)
	}
	return append(raw, '\n'), nil
}

// TrapPath is where WriteTrap puts a trap file for root: <root>/.sentinel/trap.json.
func TrapPath(root string) string {
	return filepath.Join(root, TrapDir, TrapFileName)
}

// WriteTrap writes the trap content and its signature into root/.sentinel, and
// returns the path it wrote.
//
// The content is 0644 and the folder 0755: this is not a secret, it is signed.
// A copier can read every byte of it and still cannot make the owner's server
// serve a decoy the owner did not sign.
func WriteTrap(root string, t TrapFile, key ed25519.PrivateKey) (string, error) {
	if root == "" {
		return "", fmt.Errorf("protect: writing trap content needs the app folder")
	}
	if len(key) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("protect: trap key is %d bytes; want %d", len(key), ed25519.PrivateKeySize)
	}
	if t.V != 1 {
		return "", fmt.Errorf("protect: cannot write trap v=%d; want v=1", t.V)
	}
	if !ValidTrapPrefix(t.Prefix) {
		return "", fmt.Errorf("protect: trap prefix %q must be / then [a-z0-9/-]", t.Prefix)
	}
	for _, d := range t.Decoys {
		if !underPrefix(d.Route, t.Prefix) {
			return "", fmt.Errorf("protect: decoy %q is not below the prefix %q", d.Route, t.Prefix)
		}
	}

	raw, err := trapBytes(t)
	if err != nil {
		return "", err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))

	dir := filepath.Join(root, TrapDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("protect: create %s: %w", dir, err)
	}
	path := filepath.Join(dir, TrapFileName)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return "", fmt.Errorf("protect: write %s: %w", path, err)
	}
	if err := os.WriteFile(filepath.Join(dir, TrapSigName), []byte(sig+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("protect: write %s: %w", filepath.Join(dir, TrapSigName), err)
	}
	return path, nil
}

// ReadTrap reads and verifies root/.sentinel/trap.json.
//
// Every failure is the same failure from the caller's side — a missing file, an
// unreadable signature, a tap that does not verify — because the caller's answer
// is the same for all of them: the trap is not published. The detail stays in the
// error for the plan's text.
func ReadTrap(root string, pub ed25519.PublicKey) (TrapFile, error) {
	if root == "" {
		return TrapFile{}, fmt.Errorf("protect: no app folder to read trap content from")
	}
	if len(pub) != ed25519.PublicKeySize {
		return TrapFile{}, fmt.Errorf("protect: trap public key is %d bytes; want %d", len(pub), ed25519.PublicKeySize)
	}
	dir := filepath.Join(root, TrapDir)
	raw, err := os.ReadFile(filepath.Join(dir, TrapFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TrapFile{}, fmt.Errorf("protect: no trap content at %s", filepath.Join(dir, TrapFileName))
		}
		return TrapFile{}, fmt.Errorf("protect: read trap content: %w", err)
	}
	sigRaw, err := os.ReadFile(filepath.Join(dir, TrapSigName))
	if err != nil {
		return TrapFile{}, fmt.Errorf("protect: read trap signature: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigRaw)))
	if err != nil {
		return TrapFile{}, fmt.Errorf("protect: trap signature is not base64: %w", err)
	}
	if !ed25519.Verify(pub, raw, sig) {
		return TrapFile{}, fmt.Errorf("protect: trap signature does not match its content")
	}
	var t TrapFile
	if err := json.Unmarshal(raw, &t); err != nil {
		return TrapFile{}, fmt.Errorf("protect: parse trap content: %w", err)
	}
	if t.V != 1 {
		return TrapFile{}, fmt.Errorf("protect: trap content has v=%d; want 1", t.V)
	}
	return t, nil
}
