// Package maze produces what an agent is allowed to read: honest licensing
// files first, and — only for sessions that have already misbehaved — decoys
// that carry our canaries.
//
// Two rules shape everything here. Nothing Maze writes may be destructive, and
// nothing may hide from a human: no traps in the accessibility tree, no hidden
// Unicode, no shell metacharacters. If a draft cannot be shown to a person
// openly, it does not ship.
package maze

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"
)

// Bundle is the signed maze.bundle.json from the docs/archive/WORKFLOW.md contract.
type Bundle struct {
	V        int    `json:"v"`
	App      string `json:"app"`
	Rotation string `json:"rotation"`
	// SignedAt is the real moment Approve signed this bundle. Rotation is only
	// the day it belongs to, so a screen that says "published 2 days ago" needs
	// the exact time rather than midnight.
	SignedAt  string            `json:"signedAt,omitempty"`
	Files     map[string]string `json:"files"`
	Decoys    []Decoy           `json:"decoys"`
	Signature string            `json:"signature"`
}

// Decoy is one fake thing a flagged session may find.
type Decoy struct {
	Route  string `json:"route"`
	Kind   string `json:"kind"` // "endpoint" | "page" | "row"
	Body   string `json:"body"`
	Canary string `json:"canary"`
}

// Problem is one reason a draft may not ship. Severity is "block" for anything
// that could harm a reader or a machine, "warn" for things worth seeing. Detail
// is the plain sentence a person reads; Raw keeps the technical error for the
// disclosure, so the screen never has to show a rule name to explain a fallback.
type Problem struct {
	Field    string `json:"field"`
	Rule     string `json:"rule"`
	Detail   string `json:"detail"`
	Raw      string `json:"raw,omitempty"`
	Severity string `json:"severity"`
}

// Blocking reports whether any problem must stop the bundle.
func Blocking(ps []Problem) bool {
	for _, p := range ps {
		if p.Severity == "block" {
			return true
		}
	}
	return false
}

// Sign fills Bundle.Signature over the canonical bytes of everything else.
// The bundle is signed, not encrypted: a copier can read it, which is the point.
func Sign(b Bundle, key ed25519.PrivateKey) (Bundle, error) {
	b.Signature = ""
	b.SignedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := canonical(b)
	if err != nil {
		return b, err
	}
	b.Signature = encode(ed25519.Sign(key, body))
	return b, nil
}

// VerifyBundle checks the signature against pub.
func VerifyBundle(b Bundle, pub ed25519.PublicKey) error {
	sig := b.Signature
	b.Signature = ""
	body, err := canonical(b)
	if err != nil {
		return err
	}
	raw, err := decode(sig)
	if err != nil {
		return fmt.Errorf("signature is not base64: %w", err)
	}
	if !ed25519.Verify(pub, body, raw) {
		return fmt.Errorf("signature does not match this bundle")
	}
	return nil
}

// canonical is the byte form that gets signed: the bundle without its signature,
// with maps serialised in key order (encoding/json sorts map keys).
func canonical(b Bundle) ([]byte, error) {
	return json.Marshal(struct {
		V        int               `json:"v"`
		App      string            `json:"app"`
		Rotation string            `json:"rotation"`
		SignedAt string            `json:"signedAt,omitempty"`
		Files    map[string]string `json:"files"`
		Decoys   []Decoy           `json:"decoys"`
	}{b.V, b.App, b.Rotation, b.SignedAt, b.Files, b.Decoys})
}

// RotationDate is the day a bundle belongs to. Rotation is daily so Maze content
// cannot be learned once and recognised forever.
func RotationDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}
