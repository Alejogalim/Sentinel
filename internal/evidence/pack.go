// Package evidence builds the artifact that answers "who copied us".
//
// It joins the three halves of the claim: Tripwire's marks and decoder (what was
// copied), Perimeter's ledger (who received it, from where, and exactly which
// bytes), and Witness's timestamped bundle (the marks existed before the copy).
// The result is one signed zip that verifies on a machine which has never heard
// of Sentinel.
//
// What it proves: a client at a given address, with a given user agent, received
// these exact bytes at this time, and these canary values existed before the
// suspect copy was made.
//
// What it does not prove: that a named human did it. An address is a network,
// not a person; turning one into the other is a subpoena or a platform takedown.
// The summary says so in those words rather than overclaiming.
package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
	"github.com/Alejogalim/sentinel/internal/witness"
)

// V is the pack format version. A reader that does not know a version must
// refuse the pack rather than guess at its meaning.
const V = 1

// Suspect is what was decoded: a source folder, a live URL, or pasted text.
// Exactly one is set.
type Suspect struct {
	Root string `json:"root,omitempty"`
	URL  string `json:"url,omitempty"`
	Text bool   `json:"text,omitempty"`
}

// Describe names the suspect in a sentence a reader can act on.
func (s Suspect) Describe() string {
	switch {
	case s.Root != "":
		return "source folder " + s.Root
	case s.URL != "":
		return "copy at " + s.URL
	case s.Text:
		return "pasted sample"
	default:
		return "unspecified suspect"
	}
}

// Options is everything Build needs. Every field is a value the caller already
// has: the pack never reaches the network or the disk on its own, so a test can
// build one from fixtures.
type Options struct {
	App      store.App
	Canaries []string
	// LedgerPath is the local gateway's ledger. LedgerPaths adds the copies
	// synced from remote gateways; both are read when both are set.
	LedgerPath  string
	LedgerPaths []string
	Sessions    map[string]store.Attribution // optional context from the store
	// SessionsFrom is the lazy form of Sessions: the caller cannot know the
	// session IDs before the suspect is decoded, so it hands over a lookup and
	// the builder asks for exactly the IDs it found.
	SessionsFrom func(ids []string) (map[string]store.Attribution, error)
	Suspect      Suspect
	BundleJSON   []byte // optional: the app's latest witness bundle
	Now          time.Time
}

// Item is one file inside the pack. Bytes are kept out of the manifest so the
// manifest stays small and the hashes are the contract.
type Item struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Notes  string `json:"notes,omitempty"`
}

// SessionEvidence is one client the suspect's marks point back to.
type SessionEvidence struct {
	Session   string   `json:"session"`
	Evidence  []string `json:"evidence"`
	FirstSeen string   `json:"firstSeen,omitempty"` // earliest ledger line
	IP        string   `json:"ip,omitempty"`
	// IPHash survives the retention sweep; IP does not. A pack names the address
	// while the policy keeps it, and the keyed hash after that.
	IPHash   string                 `json:"ipHash,omitempty"`
	UA       string                 `json:"ua,omitempty"`
	Requests int                    `json:"requests,omitempty"`
	Level    int                    `json:"level,omitempty"`
	Risk     float64                `json:"risk,omitempty"`
	Signals  []string               `json:"signals,omitempty"`
	Ledger   []tripwire.LedgerEntry `json:"ledger,omitempty"`
	// FromStore says whether the address and user agent were enriched by the
	// durable store or read from the ledger alone. A reader is entitled to know
	// which one the claim rests on.
	FromStore bool `json:"fromStore"`
}

// WitnessRef cites the bundle that proves the marks predate the copy.
//
// AttestedTime is the timestamp authority's own time, which is the only date a
// third party can check; Created is the bundle's claim. CanariesMissing lists
// marks the bundle names but did not find in the witnessed files, so the pack
// never repeats a claim the bundle itself could not support.
type WitnessRef struct {
	Digest          string   `json:"digest"`
	Created         string   `json:"created"`
	AttestedTime    string   `json:"attestedTime,omitempty"`
	TSA             bool     `json:"tsa"`
	Rekor           bool     `json:"rekor"`
	SubjectKind     string   `json:"subjectKind,omitempty"`
	Canaries        []string `json:"canaries,omitempty"`
	CanariesMissing []string `json:"canariesMissing,omitempty"`
	Notes           int      `json:"notes,omitempty"`
}

// Signer carries the Ed25519 signature over the manifest digest and the public
// key that checks it, so the pack is self-contained.
type Signer struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// Manifest is pack's manifest: what is inside, how it verifies, and what it
// does not say.
type Manifest struct {
	V       int    `json:"v"`
	Created string `json:"created"`
	App     struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind,omitempty"`
		URL  string `json:"url,omitempty"`
		Root string `json:"root,omitempty"`
	} `json:"app"`
	Suspect     Suspect              `json:"suspect"`
	Canaries    []string             `json:"canaries"`
	Decoded     tripwire.Decoded     `json:"decoded"`
	Sessions    []SessionEvidence    `json:"sessions"`
	Chain       tripwire.ChainReport `json:"chain"`
	Witness     *WitnessRef          `json:"witness,omitempty"`
	Items       []Item               `json:"items"`
	Signer      Signer               `json:"signer"`
	Digest      string               `json:"digest"`
	Warnings    []string             `json:"warnings,omitempty"`
	Limitations []string             `json:"limitations"`
	Summary     string               `json:"summary"`
}

// Pack is a built artifact: the manifest and the zip bytes.
type Pack struct {
	Manifest Manifest
	Zip      []byte
}

// Build decodes the suspect at its path or URL, then assembles the pack.
func Build(opts Options) (Pack, error) {
	decoded, err := decodeSuspect(opts.Suspect, opts.Canaries, opts.ledgers())
	if err != nil {
		return Pack{}, err
	}
	return buildWithDecoded(opts, decoded)
}

// BuildText is Build for a pasted sample, where the bytes come from the caller
// rather than from a path.
func BuildText(opts Options, sample []byte) (Pack, error) {
	if len(sample) == 0 {
		return Pack{}, errors.New("evidence: empty sample")
	}
	decoded, err := tripwire.DecodeLedgers(bytes.NewReader(sample), opts.Canaries, opts.ledgers())
	if err != nil {
		return Pack{}, err
	}
	return buildWithDecoded(opts, decoded)
}

// ledgers lists every ledger a pack should read: the local LedgerPath when set,
// then LedgerPaths, with blanks and duplicates dropped.
func (o Options) ledgers() []string {
	paths := make([]string, 0, len(o.LedgerPaths)+1)
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}
	add(o.LedgerPath)
	for _, p := range o.LedgerPaths {
		add(p)
	}
	return paths
}

// readLedgers reads every ledger and reports the chained state of each, so a
// pack names a remote gateway's ledger as readily as the local one. The report
// is the sum of the files': evidence that spans gateways must show that all of
// them verify.
func readLedgers(paths []string) ([]tripwire.LedgerEntry, tripwire.ChainReport, error) {
	entries := []tripwire.LedgerEntry{}
	rep := tripwire.ChainReport{OK: true}
	for _, p := range paths {
		e, err := tripwire.ReadLedger(p)
		if err != nil {
			return nil, rep, err
		}
		r := tripwire.VerifyChain(e)
		entries = append(entries, e...)
		rep.Lines += r.Lines
		rep.Chained += r.Chained
		rep.Legacy += r.Legacy
		if rep.FirstHash == "" {
			rep.FirstHash = r.FirstHash
		}
		if r.LastHash != "" {
			rep.LastHash = r.LastHash
		}
		for _, prob := range r.Problems {
			if len(paths) > 1 {
				prob = filepath.Base(p) + ": " + prob
			}
			rep.Problems = append(rep.Problems, prob)
		}
		if !r.OK {
			rep.OK = false
		}
	}
	return entries, rep, nil
}

// buildWithDecoded is the whole assembly, with the decode result already in
// hand. Both entry points share it so a pasted sample and a folder produce the
// same manifest.
func buildWithDecoded(opts Options, decoded tripwire.Decoded) (Pack, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if strings.TrimSpace(opts.App.Name) == "" {
		return Pack{}, errors.New("evidence: app name required")
	}

	entries, chain, err := readLedgers(opts.ledgers())
	if err != nil {
		return Pack{}, err
	}

	sessions := opts.Sessions
	if sessions == nil && opts.SessionsFrom != nil {
		ids := matchedIDs(decoded)
		if len(ids) > 0 {
			if sessions, err = opts.SessionsFrom(ids); err != nil {
				return Pack{}, fmt.Errorf("evidence: load sessions: %w", err)
			}
		}
	}
	joined := joinSessions(decoded, entries, sessions)

	m := Manifest{
		V:           V,
		Created:     now.UTC().Format(time.RFC3339),
		Suspect:     opts.Suspect,
		Canaries:    append([]string(nil), opts.Canaries...),
		Decoded:     decoded,
		Sessions:    joined,
		Chain:       chain,
		Limitations: limitations(),
	}
	m.App.ID, m.App.Name = opts.App.ID, opts.App.Name
	m.App.Kind, m.App.URL, m.App.Root = opts.App.Kind, opts.App.URL, opts.App.Root

	warnings := []string{}
	if len(opts.Canaries) == 0 {
		warnings = append(warnings, "the app has no stored canaries, so a mark in the copy cannot be named as yours")
	}
	if opts.BundleJSON == nil {
		warnings = append(warnings, "no witness bundle was taken, so nothing yet proves the marks predate the copy")
	} else {
		ref, err := parseBundle(opts.BundleJSON)
		if err != nil {
			return Pack{}, err
		}
		m.Witness = ref
	}
	if m.Witness != nil && len(m.Witness.CanariesMissing) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d canar%s named by the witness bundle were not found in the witnessed files; they are declared, not planted",
			len(m.Witness.CanariesMissing), plural(len(m.Witness.CanariesMissing), "y", "ies")))
	}
	if m.Witness != nil && m.Witness.AttestedTime == "" {
		warnings = append(warnings, "the witness bundle carries no attested time (no trusted timestamp), so its date is a claim rather than a timestamp")
	}
	if len(decoded.Sessions) == 0 && len(decoded.Hits) > 0 {
		warnings = append(warnings, "canaries were found but no mark or key order names a session; the hit is evidence of copying, not of who")
	}
	if !chain.OK {
		warnings = append(warnings, "the watermark ledger does not verify: an entry was edited or removed after it was written")
	}
	if opts.Suspect.URL != "" {
		warnings = append(warnings, "the URL suspect was fetched by the core; redirects are followed and the final URL is not recorded")
	}

	// Items. Every one is hashed into the manifest, so a reader can check the
	// zip's contents against the signed list.
	files := map[string][]byte{}
	add := func(name, kind string, body []byte, notes string) {
		sum := sha256.Sum256(body)
		m.Items = append(m.Items, Item{Name: name, Kind: kind, SHA256: hex.EncodeToString(sum[:]), Notes: notes})
		files[name] = body
	}
	if opts.BundleJSON != nil {
		add("witness-bundle.json", "witness", opts.BundleJSON, "the app as witnessed, with its timestamp")
	}
	add("decode.json", "decode", mustJSON(decoded), "what the decoder found in the suspect, with the evidence behind each match")
	add("ledger.jsonl", "ledger", ledgerBytes(entries, joined), "the watermark ledger lines for the sessions named below")
	add("summary.txt", "summary", []byte(summarize(m)), "this pack in plain language")
	add("suspect.json", "suspect", mustJSON(opts.Suspect), "which suspect was examined; the sample itself is not copied into the pack")
	sort.Slice(m.Items, func(i, j int) bool { return m.Items[i].Name < m.Items[j].Name })

	m.Summary = summarize(m)
	m.Warnings = warnings

	// The manifest digest is computed without the signature, then signed. The
	// signature therefore covers every item hash, the chain report and the
	// claims — replacing any of them breaks verification.
	unsigned := m
	unsigned.Signer = Signer{}
	unsigned.Digest = ""
	body, err := json.Marshal(unsigned)
	if err != nil {
		return Pack{}, fmt.Errorf("evidence: marshal manifest: %w", err)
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

// decodeSuspect runs the decoder on whichever input the caller gave.
func decodeSuspect(s Suspect, canaries, ledgers []string) (tripwire.Decoded, error) {
	switch {
	case s.Root != "":
		return tripwire.DecodePathLedgers(s.Root, canaries, ledgers)
	case s.URL != "":
		return decodeURL(s.URL, canaries, ledgers)
	case s.Text:
		return tripwire.Decoded{}, errors.New("evidence: pasted text needs the caller's bytes; use BuildText")
	default:
		return tripwire.Decoded{}, errors.New("evidence: no suspect to decode")
	}
}

// decodeURL fetches a live copy and runs the same decoder the folder path uses.
// A URL is not a file path: treating it as one was why "A live copy" failed with
// "no such file or directory".
func decodeURL(raw string, canaries, ledgers []string) (tripwire.Decoded, error) {
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return tripwire.Decoded{}, fmt.Errorf("evidence: suspect URL: %w", err)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return tripwire.Decoded{}, fmt.Errorf("evidence: fetch %s: %w", raw, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tripwire.Decoded{}, fmt.Errorf("evidence: %s answered %d", raw, resp.StatusCode)
	}
	return tripwire.DecodeLedgers(resp.Body, canaries, ledgers)
}

// matchedIDs returns the session ids a decode named, in a stable order. A
// candidate is included: it is a session the watermark suggests, and the pack
// says so in its evidence rather than silently promoting or dropping it.
func matchedIDs(d tripwire.Decoded) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range append(append([]tripwire.SessionMatch{}, d.Sessions...), d.Candidates...) {
		if m.Session == "" || seen[m.Session] {
			continue
		}
		seen[m.Session] = true
		out = append(out, m.Session)
	}
	sort.Strings(out)
	return out
}

// joinSessions ties each matched session to the ledger lines that name it and,
// when the store has one, to the durable session row.
func joinSessions(d tripwire.Decoded, entries []tripwire.LedgerEntry, fromStore map[string]store.Attribution) []SessionEvidence {
	bySession := map[string][]tripwire.LedgerEntry{}
	for _, e := range entries {
		bySession[e.Session] = append(bySession[e.Session], e)
	}
	out := []SessionEvidence{}
	add := func(m tripwire.SessionMatch) {
		lines := bySession[m.Session]
		ev := SessionEvidence{Session: m.Session, Evidence: m.Evidence, FirstSeen: m.FirstSeen, Ledger: lines}
		if len(lines) > 0 {
			ev.IP = lines[0].IP // legacy lines only; new ones carry the hash
			ev.IPHash = lines[0].IPHash
			ev.UA = lines[0].UA
			if ev.FirstSeen == "" {
				ev.FirstSeen = lines[0].TS
			}
		}
		if a, ok := fromStore[m.Session]; ok {
			ev.FromStore = true
			if a.IP != "" {
				ev.IP = a.IP
			}
			if a.IPHash != "" {
				ev.IPHash = a.IPHash
			}
			if a.UA != "" {
				ev.UA = a.UA
			}
			ev.Requests, ev.Level, ev.Risk, ev.Signals = a.Requests, a.Level, a.Risk, a.Signals
			if ev.FirstSeen == "" {
				ev.FirstSeen = a.FirstSeen.UTC().Format(time.RFC3339)
			}
		}
		out = append(out, ev)
	}
	for _, m := range d.Sessions {
		add(m)
	}
	for _, m := range d.Candidates {
		add(m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen < out[j].FirstSeen })
	return out
}

// parseBundle reads the stored bundle for its digest and proof state. A bundle
// that does not parse is an error: the pack must not claim a proof it cannot
// cite.
func parseBundle(raw []byte) (*WitnessRef, error) {
	var b witness.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("evidence: stored witness bundle: %w", err)
	}
	if b.Digest == "" {
		return nil, errors.New("evidence: stored witness bundle has no digest")
	}
	ref := &WitnessRef{
		Digest: b.Digest, Created: b.Created, TSA: b.TSA != nil, Rekor: b.Rekor != nil,
		SubjectKind: b.Subject.Kind, Canaries: append([]string{}, b.Canaries...), Notes: len(b.Notes),
	}
	if at, ok := witness.AttestedTime(b); ok {
		ref.AttestedTime = at
	}
	for _, c := range b.CanaryChecks {
		if !c.Found {
			ref.CanariesMissing = append(ref.CanariesMissing, c.Value)
		}
	}
	return ref, nil
}

// limitations is constant because it is the honest ceiling of the whole idea,
// and it belongs in every pack rather than in a README someone will not read.
func limitations() []string {
	return []string{
		"An address identifies a network, not a person. Naming the person behind it needs a subpoena or a platform takedown, and this pack is what makes either worth filing.",
		"A session id is a cookie the client may have discarded. It is asserted only with a mark or a key order the ledger recorded for that session.",
		"No single mark is proof on its own: an unusual name could be a coincidence. The pack is the combination of a mark, the bytes served, and the time.",
		"A URL suspect is fetched by the core, so it can reach addresses the core can reach. Redirects are followed; the final URL is not recorded.",
		"Traffic from a shared address (office, mobile carrier, VPN) is attributed to that address, not to one of its users.",
	}
}

// summarize writes the plain-language page a non-technical reader opens first.
func summarize(m Manifest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "EVIDENCE OF COPYING — %s\n", m.App.Name)
	fmt.Fprintf(&b, "Created %s\n\n", m.Created)

	if len(m.Sessions) == 0 {
		b.WriteString("The suspect contains no mark that this app's ledger can attribute to a client.\n")
		if len(m.Decoded.Hits) > 0 {
			b.WriteString("Canary values were found, which is evidence of copying, but none of them names a session.\n")
		}
	} else {
		fmt.Fprintf(&b, "The suspect (%s) contains watermarks that were served to %d client session(s):\n\n", m.Suspect.Describe(), len(m.Sessions))
		for _, s := range m.Sessions {
			who := s.IP
			if who == "" && s.IPHash != "" {
				who = "address removed by retention; client hash " + s.IPHash
			}
			if who == "" {
				who = "an address the ledger did not record"
			}
			fmt.Fprintf(&b, "  Session %s\n", s.Session)
			fmt.Fprintf(&b, "    Address:  %s\n", who)
			if s.UA != "" {
				fmt.Fprintf(&b, "    Client:   %s\n", s.UA)
			}
			if s.FirstSeen != "" {
				fmt.Fprintf(&b, "    Served:   %s\n", s.FirstSeen)
			}
			for _, e := range s.Evidence {
				fmt.Fprintf(&b, "    Evidence: %s\n", e)
			}
			b.WriteString("\n")
		}
	}

	if m.Witness != nil {
		when := m.Witness.AttestedTime
		if when == "" {
			when = m.Witness.Created + " (claimed, not attested)"
		}
		fmt.Fprintf(&b, "The pack cites a Witness proof for the marks:\n  digest %s, recorded %s", m.Witness.Digest, when)
		if m.Witness.TSA || m.Witness.Rekor {
			b.WriteString(" (timestamp/log entry present; the verify half says whether they check out)")
		}
		if len(m.Witness.CanariesMissing) > 0 {
			fmt.Fprintf(&b, "\n  BUT %d of the marks the proof names were not found in the witnessed files: %s",
				len(m.Witness.CanariesMissing), strings.Join(m.Witness.CanariesMissing, ", "))
		}
		b.WriteString("\nThis summary does not re-verify the proof; the signed manifest and verify.json do.\n\n")
	} else {
		b.WriteString("No witness bundle exists for this app, so this pack does not yet prove the marks predate the suspect.\n\n")
	}

	fmt.Fprintf(&b, "Integrity: %d file(s) signed with the Sentinel witness key; ledger chain %s.\n", len(m.Items), chainWords(m.Chain))
	b.WriteString("\nWhat this pack does not show: an address is a network, not a person. Identifying one\n")
	b.WriteString("needs a subpoena or a takedown request; this pack is the evidence those need.\n")
	return b.String()
}

func chainWords(r tripwire.ChainReport) string {
	if !r.OK {
		return "does not verify (an entry was edited or removed)"
	}
	if r.Legacy > 0 {
		return fmt.Sprintf("verifies (%d chained, %d written before chaining)", r.Chained, r.Legacy)
	}
	return "verifies end to end"
}

// ledgerBytes is the ledger excerpt: the lines for the sessions the pack names,
// one JSON object per line, in file order. It is bytes, not a rendered table, so
// a reader can re-verify it.
func ledgerBytes(entries []tripwire.LedgerEntry, sessions []SessionEvidence) []byte {
	if len(sessions) == 0 {
		return []byte{}
	}
	want := map[string]bool{}
	for _, s := range sessions {
		want[s.Session] = true
	}
	var buf bytes.Buffer
	for _, e := range entries {
		if !want[e.Session] {
			continue
		}
		b, err := json.Marshal(e)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func mustJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return append(b, '\n')
}

// plural is the smallest English helper in the codebase, kept here so the
// warning reads like a sentence.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
