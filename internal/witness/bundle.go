// Package witness builds and verifies timestamped proof of what an app was.
//
// A bundle is deliberately boring: hashes, a canonical digest, an RFC 3161 token
// and a transparency-log entry. Nothing about the user's code leaves the machine
// except those hashes and the digest.
package witness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"
)

// Bundle is the on-disk <app>.witness.json, per the WORKFLOW.md contract.
type Bundle struct {
	V        int      `json:"v"`
	Subject  Subject  `json:"subject"`
	Canaries []string `json:"canaries"`
	Created  string   `json:"created"`
	Digest   string   `json:"digest"`
	TSA      *TSA     `json:"tsa,omitempty"`
	Rekor    *Rekor   `json:"rekor,omitempty"`
}

// Subject is what was witnessed: a folder's files or a URL plus screenshots.
type Subject struct {
	Kind        string       `json:"kind"` // "folder" | "url"
	Name        string       `json:"name"`
	Files       []FileHash   `json:"files"`
	Screenshots []Screenshot `json:"screenshots,omitempty"`
}

// FileHash is one file's path and content hash. Paths are relative to the
// subject root so a bundle never carries a machine-specific absolute path.
type FileHash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Screenshot is a named image and its hash.
type Screenshot struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// TSA is the RFC 3161 timestamp authority answer.
type TSA struct {
	URL   string `json:"url"`
	Token string `json:"token"` // base64 DER timestamp-reply
}

// Rekor is the transparency-log entry and its inclusion proof.
type Rekor struct {
	UUID           string          `json:"uuid"`
	LogIndex       int64           `json:"logIndex"`
	InclusionProof json.RawMessage `json:"inclusionProof,omitempty"`
}

// VerifyResult is what the UI and the CLI print.
type VerifyResult struct {
	OK       bool     `json:"ok"`
	Digest   bool     `json:"digest"` // recomputed digest matches the bundle
	TSA      bool     `json:"tsa"`
	Rekor    bool     `json:"rekor"`
	Problems []string `json:"problems,omitempty"`
	// Changed lists files whose hash no longer matches the bundle, so the user
	// is told which file moved rather than that "verification failed".
	Changed []string `json:"changed,omitempty"`
}

// Digest is SHA-256 over canonical JSON (sorted keys, Go encoding/json escaping) of the
// subject and canaries. This is not RFC 8785; changing it would invalidate stored bundles.
// The same content must always produce the same digest: that is what makes the
// timestamp mean something.
func Digest(subject Subject, canaries []string) (string, error) {
	// Sort so the digest cannot depend on walk order or map iteration.
	files := make([]FileHash, len(subject.Files))
	copy(files, subject.Files)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	shots := make([]Screenshot, len(subject.Screenshots))
	copy(shots, subject.Screenshots)
	sort.Slice(shots, func(i, j int) bool { return shots[i].Name < shots[j].Name })

	can := make([]string, len(canaries))
	copy(can, canaries)
	sort.Strings(can)

	canonical := struct {
		Subject  Subject  `json:"subject"`
		Canaries []string `json:"canaries"`
	}{
		Subject: Subject{
			Kind:        subject.Kind,
			Name:        subject.Name,
			Files:       files,
			Screenshots: shots,
		},
		Canaries: can,
	}

	// encoding/json sorts struct fields by declaration order and map keys
	// lexicographically, and omits nothing here, so its output is the
	// canonical form this digest is defined over (sorted keys, Go JSON; not RFC 8785).
	body, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// New fills in the version, creation time and digest.
func New(subject Subject, canaries []string, now time.Time) (Bundle, error) {
	d, err := Digest(subject, canaries)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{
		V:        1,
		Subject:  subject,
		Canaries: canaries,
		Created:  now.UTC().Format(time.RFC3339),
		Digest:   d,
	}, nil
}

// Save writes the bundle next to the subject as <name>.witness.json.
func Save(path string, b Bundle) error {
	body, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o644)
}

// Load reads a bundle from disk.
func Load(path string) (Bundle, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, err
	}
	var b Bundle
	if err := json.Unmarshal(body, &b); err != nil {
		return Bundle{}, err
	}
	if b.V != 1 {
		return Bundle{}, errors.New("unsupported witness bundle version")
	}
	if b.Digest == "" {
		return Bundle{}, errors.New("bundle has no digest")
	}
	return b, nil
}

// CheckSubject recomputes the digest and reports which files no longer match.
// It needs the subject as it is now, so a caller re-reads the folder (or URL)
// and passes the fresh hashes.
func CheckSubject(b Bundle, current Subject) VerifyResult {
	res := VerifyResult{}
	if b.Digest == "" {
		res.Problems = append(res.Problems, "bundle has no digest")
		return res
	}
	d, err := Digest(current, b.Canaries)
	if err != nil {
		res.Problems = append(res.Problems, "cannot hash subject: "+err.Error())
		return res
	}
	res.Digest = d == b.Digest
	if !res.Digest {
		res.Problems = append(res.Problems, "subject changed since it was witnessed")
	}

	old := map[string]string{}
	for _, f := range b.Subject.Files {
		old[f.Path] = f.SHA256
	}
	for _, f := range current.Files {
		prev, ok := old[f.Path]
		if !ok {
			res.Changed = append(res.Changed, f.Path+" (new)")
			continue
		}
		if prev != f.SHA256 {
			res.Changed = append(res.Changed, f.Path)
		}
		delete(old, f.Path)
	}
	for p := range old {
		res.Changed = append(res.Changed, p+" (removed)")
	}
	sort.Strings(res.Changed)

	res.OK = res.Digest
	return res
}
