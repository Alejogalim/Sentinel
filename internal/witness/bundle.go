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

// Bundle is the on-disk <app>.witness.json, per the docs/archive/WORKFLOW.md contract.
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
//
// It answers two separate questions and never collapses them:
//
//   - Is the stored proof intact? Digest, TSA and Rekor are about the bundle.
//   - Does the app still match the recorded version? MatchesCurrent and Changed
//     are about the folder or URL as it is now.
//
// OK is the first question only. A normal code change makes MatchesCurrent
// false; it does not make a valid historical proof invalid.
type VerifyResult struct {
	OK       bool     `json:"ok"`
	Digest   bool     `json:"digest"` // the bundle's own claims still hash to its digest
	TSA      bool     `json:"tsa"`
	Rekor    bool     `json:"rekor"`
	Problems []string `json:"problems,omitempty"`
	// AttestedTime is the timestamp token's own time, when one parses. It is
	// the date a third party can check, never the bundle's editable GenTime.
	AttestedTime string `json:"attestedTime,omitempty"`
	// MatchesCurrent and Changed are only meaningful when SubjectChecked is true.
	MatchesCurrent bool     `json:"matchesCurrent"`
	SubjectChecked bool     `json:"subjectChecked"`
	SubjectError   string   `json:"subjectError,omitempty"`
	Changed        []string `json:"changed,omitempty"`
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

// CheckBundle proves the stored proof is internally consistent: the digest is
// recomputed from the bundle's own claims. It needs no folder, no network and no
// private key, so a proof file can still be checked after the app is gone.
func CheckBundle(b Bundle) VerifyResult {
	res := VerifyResult{}
	if b.V != 1 {
		res.Problems = append(res.Problems, "unsupported witness bundle version")
		return res
	}
	if b.Digest == "" {
		res.Problems = append(res.Problems, "bundle has no digest")
		return res
	}
	d, err := expectedDigest(b)
	if err != nil {
		res.Problems = append(res.Problems, "cannot hash the bundle's claims: "+err.Error())
		return res
	}
	res.Digest = d == b.Digest
	if !res.Digest {
		// Under the v2 rule the digest covers the date, notes and canary
		// sitings as well as the files, so a reader must not be sent looking
		// only at the folder.
		if b.DigestAlg == "" {
			res.Problems = append(res.Problems, "the legacy bundle's subject or canary list was edited after it was witnessed")
		} else {
			res.Problems = append(res.Problems, "the bundle does not match its digest: the files, the date, the notes or the canary sitings were edited after it was stamped")
		}
	}
	res.OK = res.Digest
	return res
}

// CompareSubject answers the other question: does the app as it is now still
// contain the version that was recorded? It does not touch the bundle's proof.
func CompareSubject(b Bundle, current Subject) (bool, []string) {
	old := map[string]string{}
	for _, f := range b.Subject.Files {
		old[f.Path] = f.SHA256
	}
	changed := make([]string, 0)
	for _, f := range current.Files {
		prev, ok := old[f.Path]
		if !ok {
			changed = append(changed, f.Path+" (new)")
			continue
		}
		if prev != f.SHA256 {
			changed = append(changed, f.Path)
		}
		delete(old, f.Path)
	}
	for p := range old {
		changed = append(changed, p+" (removed)")
	}
	sort.Strings(changed)
	return len(changed) == 0, changed
}

// CheckSubject is kept for callers that want both questions in one result. The
// Digest field is bundle integrity, not a match against current; MatchesCurrent
// says whether the files still match. Use CheckBundle + CompareSubject when the
// two answers need to be shown separately.
func CheckSubject(b Bundle, current Subject) VerifyResult {
	res := CheckBundle(b)
	res.SubjectChecked = true
	res.MatchesCurrent, res.Changed = CompareSubject(b, current)
	return res
}

// SubjectDigest is the content fingerprint: a stable hash of the file paths and
// hashes, with no date, notes or canaries. The proof digest deliberately covers
// the recording time (so a date cannot be edited), which means two recordings of
// the same content have different proof digests. This one is what the history
// groups by.
func SubjectDigest(subject Subject) string {
	files := make([]FileHash, len(subject.Files))
	copy(files, subject.Files)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	h := sha256.New()
	for _, f := range files {
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		h.Write([]byte(f.SHA256))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// When is the date a reader should quote: the timestamp token's own time when
// it parses, otherwise the bundle's recorded GenTime, otherwise the owner's
// claim. It never invents a time.
func (b Bundle) When() string {
	if t, ok := AttestedTime(b); ok {
		return t
	}
	if b.TSA != nil && b.TSA.GenTime != "" {
		return b.TSA.GenTime
	}
	return b.Created
}

// AttestedTime returns the timestamp token's own genTime, parsed from the token
// rather than trusted from the editable GenTime field. It parses the token; it
// does not check its signature or imprint, so a caller that needs a trusted date
// must also run VerifyTSA. ok is false when there is no token or it cannot be
// parsed.
func AttestedTime(b Bundle) (string, bool) {
	if b.TSA == nil || b.TSA.Token == "" {
		return "", false
	}
	t, err := tokenTime(b.TSA.Token)
	if err != nil {
		return "", false
	}
	return t.UTC().Format(time.RFC3339), true
}
