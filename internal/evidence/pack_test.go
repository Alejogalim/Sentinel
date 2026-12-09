package evidence

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/witness"
)

// fixtureLedger writes a ledger in Perimeter's format for one session. Lines are
// written without Prev, which is what a file written before the chain existed
// looks like — the pack must still build and must say so.
func fixtureLedger(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "ledger.jsonl")
	lines := []string{
		`{"ts":"2026-12-08T10:44:59Z","session":"s_evidence00001","type":"mark","mark":"ABCDEFGH","canary":"resolveTenantLedgerAliasV7","ip":"203.0.113.7","ua":"opencode/latest/2.4.5/cli","path":"/api/materials"}`,
		`{"ts":"2026-12-08T10:45:00Z","session":"s_evidence00001","type":"served","ip":"203.0.113.7","ua":"opencode/latest/2.4.5/cli","path":"/api/materials","status":200,"body_sha":"a1b2c3","records":24}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fixtureOptions(t *testing.T) Options {
	t.Helper()
	dir := t.TempDir()
	return Options{
		App:        store.App{ID: 1, Name: "Tradequote", Kind: "web", URL: "http://localhost:8000"},
		Canaries:   []string{"resolveTenantLedgerAliasV7"},
		LedgerPath: fixtureLedger(t, dir),
		Suspect:    Suspect{Text: true},
		Now:        time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
	}
}

func TestBuildTextAttributesAMarkToASession(t *testing.T) {
	opts := fixtureOptions(t)
	// The decoy row a copier would have copied: the canary plus the per-session mark.
	pack, err := BuildText(opts, []byte(`{"name":"resolveTenantLedgerAliasV7-ABCDEFGH","price":12}`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	m := pack.Manifest
	if len(m.Decoded.Sessions) != 1 {
		t.Fatalf("decoded sessions = %+v, want one", m.Decoded.Sessions)
	}
	if len(m.Sessions) != 1 {
		t.Fatalf("pack sessions = %+v, want one", m.Sessions)
	}
	got := m.Sessions[0]
	if got.IP != "203.0.113.7" || got.UA != "opencode/latest/2.4.5/cli" {
		t.Fatalf("session = %+v, want the address and client from the ledger", got)
	}
	if got.FirstSeen == "" || len(got.Ledger) != 2 {
		t.Fatalf("session = %+v, want a timestamp and both ledger lines", got)
	}
	// No witness bundle was supplied: the pack must say the marks are not yet
	// proven to predate the copy rather than quietly omitting it.
	if m.Witness != nil {
		t.Fatal("pack claims a witness bundle it was not given")
	}
	found := false
	for _, w := range m.Warnings {
		if strings.Contains(w, "witness bundle") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want one about the missing witness bundle", m.Warnings)
	}
	if !strings.Contains(m.Summary, "203.0.113.7") {
		t.Fatalf("summary does not name the address:\n%s", m.Summary)
	}
}

func TestVerifyAcceptsAnUntouchedPack(t *testing.T) {
	opts := fixtureOptions(t)
	pack, err := BuildText(opts, []byte(`resolveTenantLedgerAliasV7-ABCDEFGH`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	res, err := Verify(pack.Zip)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// The pack is internally consistent, but it cites no witness bundle, so it
	// cannot prove that the marks predate the copy. It must not be called OK.
	if res.OK {
		t.Fatalf("verify = %+v, want no precedence proof without a witness bundle", res)
	}
	if !res.Items || !res.Sig || !res.Chain || res.Witness {
		t.Fatalf("verify = %+v, want items/signature/chain true and witness false", res)
	}
	if res.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1", res.Sessions)
	}
}

func TestVerifyRejectsASwappedFile(t *testing.T) {
	opts := fixtureOptions(t)
	pack, err := BuildText(opts, []byte(`resolveTenantLedgerAliasV7-ABCDEFGH`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	m, files, err := Open(pack.Zip)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	files["summary.txt"] = []byte("nothing to see here\n")
	tampered, err := zipBytes(m, files)
	if err != nil {
		t.Fatalf("zipBytes: %v", err)
	}
	res, err := Verify(tampered)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.OK || res.Items {
		t.Fatalf("verify = %+v, want a rejected pack after a file was swapped", res)
	}
}

func TestVerifyRejectsAnEditedClaim(t *testing.T) {
	opts := fixtureOptions(t)
	pack, err := BuildText(opts, []byte(`resolveTenantLedgerAliasV7-ABCDEFGH`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	m, files, err := Open(pack.Zip)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Change the claim the signature covers: the session's address.
	m.Sessions[0].IP = "198.51.100.9"
	tampered, err := zipBytes(m, files)
	if err != nil {
		t.Fatalf("zipBytes: %v", err)
	}
	res, err := Verify(tampered)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.OK || res.Sig {
		t.Fatalf("verify = %+v, want the signature to fail on an edited claim", res)
	}
}

func TestBuildWithoutACanarySaysSo(t *testing.T) {
	opts := fixtureOptions(t)
	opts.Canaries = nil
	pack, err := BuildText(opts, []byte(`no marks here`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	if len(pack.Manifest.Sessions) != 0 {
		t.Fatal("attributed a session with no canaries to look for")
	}
	if len(pack.Manifest.Warnings) == 0 {
		t.Fatal("no warning on a pack that cannot attribute anything")
	}
}

// The pack must use the attested time and must not repeat a canary claim the
// bundle itself could not support.
func TestEvidenceUsesAttestedTimeAndFlagsUnplantedCanaries(t *testing.T) {
	opts := fixtureOptions(t)
	subj := witness.Subject{Kind: "folder", Name: "tradequote", Files: []witness.FileHash{{Path: "src/api.ts", SHA256: "00"}}}
	checks := []witness.CanaryCheck{
		{Value: "resolveTenantLedgerAliasV7", Found: false},
		{Value: "otherMarkV2", File: "src/api.ts", Line: 4, Found: true},
	}
	b, err := witness.NewWith(subj, []string{"resolveTenantLedgerAliasV7", "otherMarkV2"}, checks, nil,
		time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	b.TSA = &witness.TSA{URL: "http://timestamp.digicert.com", GenTime: "2026-12-08T10:00:01Z", Anchor: "system-roots"}
	// A timestamp token is the authority's statement; the pack must quote the
	// token's time, not the editable GenTime field. Use a real RFC 3161 reply
	// captured from DigiCert so the token parses.
	der, err := os.ReadFile("../witness/testdata/digicert-tsr.der")
	if err != nil {
		t.Fatalf("read timestamp fixture: %v", err)
	}
	b.TSA.Token = base64.StdEncoding.EncodeToString(der)
	attested, ok := witness.AttestedTime(b)
	if !ok {
		t.Fatal("timestamp fixture did not parse")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	opts.BundleJSON = raw

	pack, err := BuildText(opts, []byte(`{"name":"resolveTenantLedgerAliasV7-ABCDEFGH"}`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	if pack.Manifest.Witness == nil || pack.Manifest.Witness.AttestedTime != attested {
		t.Fatalf("witness ref = %+v, want the token time %s", pack.Manifest.Witness, attested)
	}
	if len(pack.Manifest.Witness.CanariesMissing) != 1 {
		t.Fatalf("canaries missing = %v, want the unplanted one", pack.Manifest.Witness.CanariesMissing)
	}
	warned := false
	for _, w := range pack.Manifest.Warnings {
		if strings.Contains(w, "declared, not planted") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("warnings = %v, want the unplanted-canary warning", pack.Manifest.Warnings)
	}
	if !strings.Contains(pack.Manifest.Summary, attested) {
		t.Fatalf("summary does not cite the attested time:\n%s", pack.Manifest.Summary)
	}
	if strings.Contains(pack.Manifest.Summary, "witnessed before this suspect was seen:\n  digest") &&
		!strings.Contains(pack.Manifest.Summary, "BUT 1 of those marks") {
		t.Fatalf("summary claims the marks without the caveat:\n%s", pack.Manifest.Summary)
	}
}

// A bundle inside a pack must hold up on its own: editing it or dating it after
// the pack used to pass, because the pack only hashed the file.
func TestVerifyRejectsATamperedWitnessBundle(t *testing.T) {
	opts := fixtureOptions(t)
	subj := witness.Subject{Kind: "folder", Name: "tradequote", Files: []witness.FileHash{{Path: "src/api.ts", SHA256: "00"}}}
	b, err := witness.NewWith(subj, []string{"resolveTenantLedgerAliasV7"}, nil, nil,
		time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	opts.BundleJSON = raw
	pack, err := BuildText(opts, []byte(`resolveTenantLedgerAliasV7-ABCDEFGH`))
	if err != nil {
		t.Fatal(err)
	}

	// Edit the bundle's date inside the zip: the item hash changes, and even if
	// it were re-listed, the digest no longer covers it.
	m, files, err := Open(pack.Zip)
	if err != nil {
		t.Fatal(err)
	}
	var got witness.Bundle
	if err := json.Unmarshal(files["witness-bundle.json"], &got); err != nil {
		t.Fatal(err)
	}
	got.Created = "2025-01-01T00:00:00Z"
	edited, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	files["witness-bundle.json"] = edited
	tampered, err := zipBytes(m, files)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Witness {
		t.Fatalf("verify = %+v, want the witness half rejected", res)
	}
}

// A bundle taken after the pack cannot prove the app came first.
func TestVerifyRejectsABundleNewerThanThePack(t *testing.T) {
	opts := fixtureOptions(t) // pack created 2026-12-08 12:00
	subj := witness.Subject{Kind: "folder", Name: "tradequote", Files: []witness.FileHash{{Path: "src/api.ts", SHA256: "00"}}}
	future := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	b, err := witness.NewWith(subj, []string{"resolveTenantLedgerAliasV7"}, nil, nil, future)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	opts.BundleJSON = raw
	pack, err := BuildText(opts, []byte(`resolveTenantLedgerAliasV7-ABCDEFGH`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(pack.Zip)
	if err != nil {
		t.Fatal(err)
	}
	if res.Witness {
		t.Fatalf("verify = %+v, want a bundle taken after the pack rejected", res)
	}
	cited := false
	for _, p := range res.Problems {
		if strings.Contains(p, "taken after this pack") {
			cited = true
		}
	}
	if !cited {
		t.Fatalf("problems = %v, want the chronology problem named", res.Problems)
	}
}

// "A live copy" is a supported suspect kind. It must fetch the page and run the
// same decoder as the folder path, not call os.Stat on a URL.
func TestBuildFromAURLAttributesAMark(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"name":"resolveTenantLedgerAliasV7-ABCDEFGH","price":12}`))
	}))
	defer srv.Close()

	opts := fixtureOptions(t)
	opts.Suspect = Suspect{URL: srv.URL}
	pack, err := Build(opts)
	if err != nil {
		t.Fatalf("Build from URL: %v", err)
	}
	if len(pack.Manifest.Sessions) != 1 {
		t.Fatalf("sessions = %+v, want the one the mark names", pack.Manifest.Sessions)
	}
	if len(pack.Manifest.Decoded.Hits) == 0 {
		t.Fatal("URL decode found no mark")
	}
}

// TestBuildReadsASecondLedger: a copy served by a remote gateway must name the
// session in that gateway's synced ledger, not just the local one.
func TestBuildReadsASecondLedger(t *testing.T) {
	opts := fixtureOptions(t)
	remote := filepath.Join(t.TempDir(), "remote-ledger.jsonl")
	lines := []string{
		`{"ts":"2026-12-08T11:00:00Z","session":"s_remote000001","type":"mark","mark":"REMOTE23","canary":"resolveTenantLedgerAliasV7","ip":"198.51.100.9","ua":"copybot/1.0","path":"/api/materials"}`,
	}
	if err := os.WriteFile(remote, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.LedgerPaths = []string{remote}

	pack, err := BuildText(opts, []byte(`{"name":"resolveTenantLedgerAliasV7-REMOTE23","price":9}`))
	if err != nil {
		t.Fatalf("BuildText: %v", err)
	}
	m := pack.Manifest
	var found *SessionEvidence
	for i := range m.Sessions {
		if m.Sessions[i].Session == "s_remote000001" {
			found = &m.Sessions[i]
		}
	}
	if found == nil {
		t.Fatalf("sessions = %+v, want the remote ledger's session", m.Sessions)
	}
	if found.IP != "198.51.100.9" || len(found.Ledger) != 1 {
		t.Fatalf("session = %+v, want the address and line from the remote ledger", *found)
	}
	if m.Chain.Lines != 3 || !m.Chain.OK {
		t.Fatalf("chain = %+v, want both ledgers read and verifying", m.Chain)
	}
	if !strings.Contains(m.Summary, "198.51.100.9") {
		t.Fatalf("summary does not name the remote address:\n%s", m.Summary)
	}
}
