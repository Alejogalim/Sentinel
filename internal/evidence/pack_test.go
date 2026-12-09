package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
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
	if !res.OK || !res.Items || !res.Sig {
		t.Fatalf("verify = %+v, want a clean pack", res)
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
