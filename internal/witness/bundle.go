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
	V       int     `json:"v"`
	Subject Subject `json:"subject"`
	// DigestAlg names the digest rule. Empty means the original rule, which
	// covered only the subject and the canary list; vouched marks a bundle that
	// also commits to its version, its created time, its notes and whether each
	// canary was found in the files. Old bundles keep verifying under the old
	// rule; nothing is rewritten.
	DigestAlg string `json:"digestAlg,omitempty"`
	// Canaries are the marks this app claims. CanaryChecks says, per mark,
	// whether it was actually found in the hashed files — declared is not the
	// same as planted, and the bundle must not blur the two.
	Canaries     []string      `json:"canaries"`
	CanaryChecks []CanaryCheck `json:"canaryChecks,omitempty"`
	// Notes record what the snapshot left out: files over the size cap, the file
	// cap, unreadable directories, symlinks. A partial fingerprint that does not
	// say it is partial is the worst kind of evidence.
	Notes   []string `json:"notes,omitempty"`
	Created string   `json:"created"`
	Digest  string   `json:"digest"`
	TSA     *TSA     `json:"tsa,omitempty"`
	Rekor   *Rekor   `json:"rekor,omitempty"`
}

// CanaryCheck is one canary and where it was found, if it was.
type CanaryCheck struct {
	Value string `json:"value"`
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
	Found bool   `json:"found"`
}

// DigestAlgV2 is the rule new bundles use.
const DigestAlgV2 = "sha256-v2"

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
//
// GenTime is the authority's own attested time, copied out of the token when it
// was stored. It is the only date in this bundle that a third party can check:
// Created is a field the owner writes, so a reader must compare the two and
// believe GenTime. Anchor names the trust set that proved the token's signing
// chain, so "verified" never means "we happened to trust whatever answered".
type TSA struct {
	URL     string `json:"url"`
	Token   string `json:"token"` // base64 DER timestamp-reply
	GenTime string `json:"genTime,omitempty"`
	Anchor  string `json:"anchor,omitempty"` // "freetsa-embedded" | "system-roots"
}

// Rekor is the transparency-log entry and its inclusion proof.
//
// The fields after LogIndex are what make the log half checkable by someone
// else: Body is the entry the log accepted, PublicKey is the witness key that
// signed it, and the checkpoint inside the proof is the log's signed tree head.
// A bundle without them is an older one, and its log half can only be checked
// on the machine that still holds the private key.
type Rekor struct {
	UUID           string          `json:"uuid"`
	LogIndex       int64           `json:"logIndex"`
	LogID          string          `json:"logID,omitempty"`
	IntegratedTime int64           `json:"integratedTime,omitempty"`
	Body           string          `json:"body,omitempty"`      // base64, exactly as the log returned it
	PublicKey      string          `json:"publicKey,omitempty"` // PEM of the witness key that signed the entry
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

// New fills in the version, creation time and digest under the current rule.
func New(subject Subject, canaries []string, now time.Time) (Bundle, error) {
	return NewWith(subject, canaries, nil, nil, now)
}

// NewWith is New plus what the snapshot found: where each canary sits in the
// files, and what the walk left out. Both are part of the digest, so a bundle
// cannot quietly acquire or drop a claim after it was stamped.
func NewWith(subject Subject, canaries []string, checks []CanaryCheck, notes []string, now time.Time) (Bundle, error) {
	b := Bundle{
		V:            1,
		Subject:      subject,
		DigestAlg:    DigestAlgV2,
		Canaries:     canaries,
		CanaryChecks: checks,
		Notes:        notes,
		Created:      now.UTC().Format(time.RFC3339),
	}
	d, err := payloadDigest(b)
	if err != nil {
		return Bundle{}, err
	}
	b.Digest = d
	return b, nil
}

// payloadDigest is the v2 rule: SHA-256 over the bundle's claims, including the
// creation time and the canary sitings. It is deliberately over a small,
// explicit struct rather than the whole Bundle, so adding a field that is not a
// claim does not invalidate stored evidence.
func payloadDigest(b Bundle) (string, error) {
	files := make([]FileHash, len(b.Subject.Files))
	copy(files, b.Subject.Files)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	shots := make([]Screenshot, len(b.Subject.Screenshots))
	copy(shots, b.Subject.Screenshots)
	sort.Slice(shots, func(i, j int) bool { return shots[i].Name < shots[j].Name })

	can := make([]string, len(b.Canaries))
	copy(can, b.Canaries)
	sort.Strings(can)

	checks := make([]CanaryCheck, len(b.CanaryChecks))
	copy(checks, b.CanaryChecks)
	sort.Slice(checks, func(i, j int) bool { return checks[i].Value < checks[j].Value })

	notes := make([]string, len(b.Notes))
	copy(notes, b.Notes)
	sort.Strings(notes)

	canonical := struct {
		V            int           `json:"v"`
		DigestAlg    string        `json:"digestAlg"`
		Created      string        `json:"created"`
		Subject      Subject       `json:"subject"`
		Canaries     []string      `json:"canaries"`
		CanaryChecks []CanaryCheck `json:"canaryChecks,omitempty"`
		Notes        []string      `json:"notes,omitempty"`
	}{
		V:         b.V,
		DigestAlg: b.DigestAlg,
		Created:   b.Created,
		Subject: Subject{
			Kind:        b.Subject.Kind,
			Name:        b.Subject.Name,
			Files:       files,
			Screenshots: shots,
		},
		Canaries:     can,
		CanaryChecks: checks,
		Notes:        notes,
	}
	body, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// expectedDigest recomputes what this bundle's digest should be, under the rule
// it was written with. A bundle with no alg predates v2 and is checked the old
// way, so stored evidence keeps verifying.
func expectedDigest(b Bundle) (string, error) {
	if b.DigestAlg == "" {
		return Digest(b.Subject, b.Canaries)
	}
	return payloadDigest(b)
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
	// Recompute with the subject as it is now, under the rule the bundle was
	// written with. The bundle's own claims (created, notes, canary sitings)
	// come from the bundle, so editing any of them breaks the digest too.
	fresh := b
	fresh.Subject = current
	d, err := expectedDigest(fresh)
	if err != nil {
		res.Problems = append(res.Problems, "cannot hash subject: "+err.Error())
		return res
	}
	res.Digest = d == b.Digest
	if !res.Digest {
		// Under the v2 rule the digest also covers the date, the notes and the
		// canary sitings, so naming only the subject would send a reader looking
		// in the wrong place.
		if b.DigestAlg == "" {
			res.Problems = append(res.Problems, "subject changed since it was witnessed")
		} else {
			res.Problems = append(res.Problems, "the bundle no longer matches its digest: the subject, the date, the notes or the canary sitings were edited after it was stamped")
		}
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

// When is the date a reader should quote: the authority's attested time when
// there is one, otherwise the bundle's own claim. It never invents a time.
func (b Bundle) When() string {
	if b.TSA != nil && b.TSA.GenTime != "" {
		return b.TSA.GenTime
	}
	return b.Created
}
