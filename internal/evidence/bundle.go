package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/tripwire"
	"github.com/Alejogalim/sentinel/internal/witness"
)

// VBundle is the format version of a caller-assembled signed pack. Version 1 is
// evidence.Build's decode pack; version 2 is a set of files a caller wrote and
// this package sealed, such as Lineup's case file.
const VBundle = 2

// KindLineup marks a pack assembled by Lineup from a comparison report. A
// reader that does not know a kind can still verify the hashes and signature;
// the kind only says which claim record the manifest carries.
const KindLineup = "lineup"

// BundleFile is one file a caller wants inside the signed pack. Name is the
// path inside the zip and is validated: a pack never escapes its own archive.
type BundleFile struct {
	Name  string
	Kind  string
	Notes string
	Body  []byte
}

// Bundle is a signed pack a caller assembles from files it already has. Nothing
// here is decoded, fetched or rendered: the caller owns the content and this
// package owns the integrity — a SHA-256 per file, a manifest digest, and an
// Ed25519 signature over that digest.
type Bundle struct {
	// Kind names the claim record: KindLineup for a Lineup case pack.
	Kind string
	// Created is when the pack was built. Zero means now.
	Created time.Time
	AppID   int64
	AppName string
	AppURL  string
	// Claim is marshalled into the manifest as the machine-readable claim the
	// signature covers: strength, marks, sessions, chain state.
	Claim any
	// Summary is the plain-language page for packs that carry one. A pack whose
	// content is a printable report leaves it empty.
	Summary string
	Files   []BundleFile
	// Chain is the watermark ledger's chain state at assembly time; a pack that
	// contains no ledger says OK with no lines.
	Chain   tripwire.ChainReport
	Witness *WitnessRef
	// Limitations and Warnings are the pack's own honest ceiling. A caller that
	// writes its own limitations file still lists them here, so the signed claim
	// says the same thing as the readable one.
	Limitations []string
	Warnings    []string
}

// Seal hashes every file, writes and signs the manifest, and returns the zip.
func Seal(b Bundle) (Pack, error) {
	if strings.TrimSpace(b.Kind) == "" {
		return Pack{}, errors.New("evidence: bundle kind required")
	}
	if strings.TrimSpace(b.AppName) == "" {
		return Pack{}, errors.New("evidence: app name required")
	}
	if len(b.Files) == 0 {
		return Pack{}, errors.New("evidence: bundle has no files")
	}
	seen := map[string]bool{}
	files := make(map[string][]byte, len(b.Files))
	m := Manifest{
		V:           VBundle,
		Kind:        b.Kind,
		Chain:       b.Chain,
		Witness:     b.Witness,
		Limitations: b.Limitations,
		Warnings:    b.Warnings,
		Summary:     b.Summary,
	}
	created := b.Created
	if created.IsZero() {
		created = time.Now()
	}
	m.Created = created.UTC().Format(time.RFC3339)
	m.App.ID, m.App.Name, m.App.URL = b.AppID, b.AppName, b.AppURL

	if b.Claim != nil {
		claim, err := json.Marshal(b.Claim)
		if err != nil {
			return Pack{}, fmt.Errorf("evidence: marshal claim: %w", err)
		}
		m.Claim = claim
	}

	for _, f := range b.Files {
		name := strings.TrimSpace(f.Name)
		if err := checkItemName(name); err != nil {
			return Pack{}, err
		}
		if seen[name] {
			return Pack{}, fmt.Errorf("evidence: %s appears twice in the bundle", name)
		}
		seen[name] = true
		sum := sha256.Sum256(f.Body)
		m.Items = append(m.Items, Item{Name: name, Kind: f.Kind, SHA256: hex.EncodeToString(sum[:]), Notes: f.Notes})
		files[name] = f.Body
	}
	sortItems(m.Items)
	return signAndZip(m, files)
}

// checkItemName refuses a path that would land outside the archive when
// extracted. A pack is opened by other people, often by scripts.
func checkItemName(name string) error {
	switch {
	case name == "":
		return errors.New("evidence: bundle file has no name")
	case strings.Contains(name, "\\"):
		return fmt.Errorf("evidence: %q is not a zip path", name)
	case strings.HasPrefix(name, "/"):
		return fmt.Errorf("evidence: %q is absolute", name)
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." || part == "." {
			return fmt.Errorf("evidence: %q walks out of the pack", name)
		}
	}
	return nil
}

// signAndZip is the one place a manifest gets its digest, its signature and its
// archive, so the decode pack and a sealed bundle cannot drift apart: both sign
// the same canonical form that Verify recomputes.
func signAndZip(m Manifest, files map[string][]byte) (Pack, error) {
	body, err := manifestBytes(m)
	if err != nil {
		return Pack{}, err
	}
	sum := sha256.Sum256(body)
	m.Digest = hex.EncodeToString(sum[:])

	priv, err := witness.LoadOrCreateKey()
	if err != nil {
		return Pack{}, fmt.Errorf("evidence: witness key: %w", err)
	}
	sig := ed25519.Sign(priv, sum[:])
	m.Signer = Signer{Algorithm: "ed25519", PublicKey: string(witness.PublicKeyPEM(priv)), Signature: hex.EncodeToString(sig)}

	z, err := zipBytes(m, files)
	if err != nil {
		return Pack{}, err
	}
	return Pack{Manifest: m, Zip: z}, nil
}

// sortItems orders a manifest's file list by name, so the signed digest does
// not depend on the order a caller happened to add files in.
func sortItems(items []Item) {
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
}
