package lineup

import (
	"context"
	"encoding/json"
	"fmt"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/evidence"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// exportFixture builds a stored report with everything a pack must carry: a
// strong mark with its excerpt and byte hash, a session the ledger names, a
// screenshot pair, a coverage gap, and a witness bundle that predates the run.
type exportFixture struct {
	st    *store.Store
	rep   Report
	shots map[string][]byte
}

func newExportFixture(t *testing.T) exportFixture {
	t.Helper()
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	st, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()

	app, err := st.CreateApp(ctx, store.App{Name: "Tradequote", Kind: "web", URL: "https://tradequote.example"})
	if err != nil {
		t.Fatal(err)
	}
	// The bundle's own created time is what the chronology check reads, not the
	// row's: a bundle stored today can say it snapshotted last week.
	bundle := []byte(`{"v":1,"created":"2026-12-01T09:00:00Z","digest":"` + strings.Repeat("a", 64) + `"}`)
	wid, err := st.SaveWitness(ctx, app.ID, strings.Repeat("a", 64), bundle)
	if err != nil {
		t.Fatal(err)
	}

	rep := Report{
		AppID:   app.ID,
		App:     "Tradequote",
		V:       ReportVersion,
		Created: "2026-12-06T14:10:00Z",
		Inputs: Inputs{
			OriginalURL: "https://tradequote.example",
			Browser:     "chromium 140",
			StartedAt:   "2026-12-06T14:00:00Z",
			FinishedAt:  "2026-12-06T14:10:00Z",
		},
		Suspect: Suspect{URL: "https://copy.example", Root: filepath.Join(homeOf(t), "src", "copy")},
		Steps: []Step{
			{Name: "Home", OriginalShot: "step-01-original.png", SuspectShot: "step-01-suspect.png", PHashDistance: 4, Status: "ok", Comparable: true, At: "2026-12-06T14:02:00Z", HTTPStatus: 200, BodySHA256: strings.Repeat("b", 64)},
			{Name: "Settings", OriginalShot: "step-02-original.png", SuspectShot: "step-02-suspect.png", PHashDistance: 22, Status: "ok", Comparable: true},
			{Name: "Reports", Status: "capture_error", Error: "timeout after 20s"},
		},
		Tripwire: TripwireEvidence{
			Hits: []tripwire.Hit{{
				Canary: "BM-7741-Q", Kind: "record", Mark: "K3PZ7QXR",
				Where: "data/materials.json:3027", Strong: true,
				Excerpt: `{"sku":"K3PZ7QXR","name":"Acme 12mm","price":12}`,
				SHA256:  strings.Repeat("c", 64),
				Session: "s_ab12", FirstSeen: "2026-12-06T14:02:00Z",
			}},
			Sessions: []tripwire.SessionMatch{{
				Session: "s_ab12", FirstSeen: "2026-12-06T14:02:00Z",
				Evidence: []string{"mark BM-7741-Q-K3PZ7QXR"},
				Client:   &tripwire.Client{IPHash: strings.Repeat("d", 64), UALabel: "Chrome", Records: 11},
			}},
			Ledger: []string{`{"ts":"2026-12-06T14:02:00Z","session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"BM-7741-Q","ip":"203.0.113.7","ua":"Chrome/140"}`},
		},
		Verdict: Verdict{
			Strength: StrengthProof,
			Copied:   true,
			Why:      []string{"A record mark planted in your data appears in their copy."},
			Next:     []string{"Put Perimeter in front of your app"},
		},
		Witness:  &WitnessRef{ID: wid, Created: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), Digest: strings.Repeat("a", 64)},
		Searched: Searched{Marks: 3, Strong: 2, Ledgers: []LedgerRef{{Path: filepath.Join(t.TempDir(), "gone.jsonl"), Lines: 12, Tail: "deadbeef"}}},
		Coverage: Coverage{
			Fetched:   []string{"https://copy.example/", "https://copy.example/materials"},
			Skipped:   []string{"big.har"},
			Truncated: []string{"page text step 2"},
			Notes:     []string{"one navigation label was dropped"},
		},
	}
	shots := map[string][]byte{
		"step-01-original.png": solidPNG(t, 8, 8, color.White),
		"step-01-suspect.png":  solidPNG(t, 8, 8, color.White),
		"step-02-original.png": solidPNG(t, 8, 8, color.White),
		"step-02-suspect.png":  solidPNG(t, 8, 8, color.Black),
	}
	rep = seedReport(t, st, app.ID, rep, shots)
	return exportFixture{st: st, rep: rep, shots: shots}
}

// homeOf is the user's home directory, or a stand-in when the machine has none.
func homeOf(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "/home/exporter"
	}
	return home
}

func exportBytes(t *testing.T, f exportFixture, opts ExportOptions) []byte {
	t.Helper()
	opts.Ctx = context.Background()
	opts.Store = f.st
	opts.Shots = f.shots
	pack, err := Export(f.rep, opts)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	return pack
}

// TestExportVerifiesOfflineAndCarriesNoPrivatePaths is the pack's contract: a
// machine with no Sentinel can check the hashes and the signature, and the zip
// itself never leaks the exporter's account name or a visitor's address.
func TestExportVerifiesOfflineAndCarriesNoPrivatePaths(t *testing.T) {
	f := newExportFixture(t)
	pack := exportBytes(t, f, ExportOptions{Now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)})

	res, err := evidence.Verify(pack)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.OK || !res.Items || !res.Sig {
		t.Fatalf("pack does not verify: %+v", res)
	}

	files := unzipNames(t, pack)
	for _, want := range []string{
		"pack.json", "signed.json", "report.html", "report.json", "marks.json",
		"ledger.jsonl", "chain.json", "limitations.md", "VERIFY.txt", "witness.json",
		"excerpts/1.txt", "screens/step-01-original.png", "screens/step-01-suspect.png",
	} {
		if !files[want] {
			t.Errorf("pack is missing %s (has %v)", want, keysOf(files))
		}
	}

	// No raw visitor address, no account name, anywhere in the archive.
	if strings.Contains(string(pack), "203.0.113.7") {
		t.Error("pack contains a raw visitor address")
	}
	if home := homeOf(t); strings.Contains(string(pack), home) {
		t.Errorf("pack contains the home directory %s", home)
	}
	// The report's own ledger copy is redacted, keyed hash kept.
	reportBody := unzipBody(t, pack, "report.json")
	var stored Report
	if err := json.Unmarshal(reportBody, &stored); err != nil {
		t.Fatalf("report.json: %v", err)
	}
	if len(stored.Tripwire.Ledger) != 1 || strings.Contains(stored.Tripwire.Ledger[0], `"ip"`) {
		t.Errorf("report.json ledger line still carries the raw address: %v", stored.Tripwire.Ledger)
	}
	if !strings.HasPrefix(stored.Suspect.Root, "~") {
		t.Errorf("the suspect's root was not relativised: %q", stored.Suspect.Root)
	}

	html := string(unzipBody(t, pack, "report.html"))
	for _, want := range []string{"Proof", "Proof timeline", "Your work was recorded", "A visitor took data", "BM-7741-Q", "near-identical", "different", "capture failed", "big.har"} {
		if !strings.Contains(html, want) {
			t.Errorf("report.html is missing %q", want)
		}
	}
	if strings.Contains(html, "pHash distance 64") {
		t.Error("a 64 is printed as a comparable distance")
	}
	// Strength first: the strength line appears before the marks table.
	if strings.Index(html, "Proof timeline") > strings.Index(html, "Marks found") {
		t.Error("the page puts the marks before the proof timeline")
	}

	// The excerpt carries the source bytes and the hash of the file they came from.
	excerpt := string(unzipBody(t, pack, "excerpts/1.txt"))
	if !strings.Contains(excerpt, "Acme 12mm") || !strings.Contains(excerpt, strings.Repeat("c", 64)) {
		t.Errorf("excerpt does not quote the bytes and hash: %s", excerpt)
	}
	if !strings.Contains(string(unzipBody(t, pack, "limitations.md")), "could not be re-read at export") {
		t.Error("limitations.md does not say the ledger could not be re-verified")
	}
	// The line count recorded at comparison time and the one at export are both
	// printed, so a reader can see the ledger changed under the record.
	if !strings.Contains(string(unzipBody(t, pack, "chain.json")), "had 12 line(s) at comparison time") {
		t.Error("chain.json does not name the line-count mismatch")
	}
	if !strings.Contains(string(unzipBody(t, pack, "VERIFY.txt")), "sha256sum") {
		t.Error("VERIFY.txt does not explain the offline hash check")
	}
}

// TestExportExcludesAWitnessMadeAfterTheComparison is the chronology rule: a
// bundle created after the copy was found proves nothing about who was first.
func TestExportExcludesAWitnessMadeAfterTheComparison(t *testing.T) {
	f := newExportFixture(t)
	ctx := context.Background()
	// A newer bundle, created after the comparison started.
	late := []byte(`{"v":1,"created":"2026-12-07T08:00:00Z","digest":"` + strings.Repeat("e", 64) + `"}`)
	lateID, err := f.st.SaveWitness(ctx, f.rep.AppID, strings.Repeat("e", 64), late)
	if err != nil {
		t.Fatal(err)
	}
	f.rep.Witness = &WitnessRef{ID: lateID, Digest: strings.Repeat("e", 64)}

	pack := exportBytes(t, f, ExportOptions{})
	for name := range unzipNames(t, pack) {
		if name == "witness.json" {
			t.Fatal("the pack carries a witness bundle created after the comparison")
		}
	}
	lim := string(unzipBody(t, pack, "limitations.md"))
	if !strings.Contains(lim, "no contemporaneous authorship snapshot") {
		t.Errorf("limitations.md does not name the missing chronology: %s", lim)
	}
	if html := string(unzipBody(t, pack, "report.html")); strings.Contains(html, "Your work was recorded") {
		t.Error("the timeline claims an authorship snapshot the pack does not carry")
	}
	if res, err := evidence.Verify(pack); err != nil || !res.OK {
		t.Fatalf("pack with no witness must still verify: %v %+v", err, res)
	}
}

// TestExportWritesDraftedNotices: the pack carries the drafts the user asked
// for, one file per channel, and nothing else.
func TestExportWritesDraftedNotices(t *testing.T) {
	f := newExportFixture(t)
	pack := exportBytes(t, f, ExportOptions{Notices: []DraftedNotice{{
		Channel:   "github_dmca",
		Recipient: "GitHub copyright claims",
		Subject:   "DMCA notice: acme/quote copies Tradequote",
		Body:      "To GitHub's copyright claims team:\n\nRepository: https://github.com/acme/quote\n",
	}}})
	if !unzipNames(t, pack)["notices/github_dmca.md"] {
		t.Fatalf("pack has no notices/github_dmca.md (has %v)", keysOf(unzipNames(t, pack)))
	}
	body := string(unzipBody(t, pack, "notices/github_dmca.md"))
	if !strings.Contains(body, "To: GitHub copyright claims") || !strings.Contains(body, "Subject: DMCA notice") {
		t.Errorf("notice file lost its addressing: %s", body)
	}
	for name := range unzipNames(t, pack) {
		if strings.HasPrefix(name, "notices/") && name != "notices/github_dmca.md" {
			t.Errorf("pack drafted a notice nobody asked for: %s", name)
		}
	}

	// A later draft of the same channel replaces the earlier one.
	pack = exportBytes(t, f, ExportOptions{Notices: []DraftedNotice{
		{Channel: "vercel", Recipient: "Vercel", Subject: "first", Body: "old text\n"},
		{Channel: "vercel", Recipient: "Vercel", Subject: "second", Body: "new text\n"},
	}})
	if got := string(unzipBody(t, pack, "notices/vercel.md")); strings.Contains(got, "old text") || !strings.Contains(got, "new text") {
		t.Errorf("pack kept the older draft of a channel: %s", got)
	}
}

// TestExportNamesScreensByWord pins the rule that a raw distance is never the
// headline: the word comes first and a missing capture is never a score.
func TestExportNamesScreensByWord(t *testing.T) {
	cases := []struct {
		step Step
		want string
	}{
		{Step{Name: "a", OriginalShot: "a.png", SuspectShot: "b.png", PHashDistance: 2}, "near-identical"},
		{Step{Name: "b", OriginalShot: "a.png", SuspectShot: "b.png", PHashDistance: 11}, "similar"},
		{Step{Name: "c", OriginalShot: "a.png", SuspectShot: "b.png", PHashDistance: 28}, "different"},
		{Step{Name: "d", OriginalShot: "a.png", PHashDistance: 64}, "missing on their side"},
		{Step{Name: "e", OriginalShot: "a.png", SuspectShot: "b.png", Status: "missing_control"}, "missing on their side"},
		{Step{Name: "f", Status: "capture_error"}, "capture failed"},
	}
	for _, c := range cases {
		if got := screenWord(c.step); !strings.Contains(got, c.want) {
			t.Errorf("screenWord(%s) = %q, want %q", c.step.Name, got, c.want)
		}
	}
}

// TestExportIsStableForTheSameReport: two exports of one report at the same
// moment differ only if the content changed, which is what makes a pack hash
// comparable between copies.
func TestExportIsStableForTheSameReport(t *testing.T) {
	f := newExportFixture(t)
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	first := exportBytes(t, f, ExportOptions{Now: at})
	second := exportBytes(t, f, ExportOptions{Now: at})
	if string(first) != string(second) {
		t.Error("the same report exported twice at the same time produced different archives")
	}
	if fmt.Sprint(len(first)) == "0" {
		t.Fatal("empty pack")
	}
}

// TestExportReportstheLedgerChain: when the ledger the report names is still on
// disk, the pack re-verifies it and carries the counts a reader can check.
func TestExportReportsTheLedgerChain(t *testing.T) {
	f := newExportFixture(t)
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	line := `{"ts":"2026-12-06T14:02:00Z","session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"BM-7741-Q","ip":"203.0.113.7"}`
	if err := os.WriteFile(ledgerPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.rep.Searched.Ledgers = []LedgerRef{{Path: ledgerPath, Lines: 1}}

	pack := exportBytes(t, f, ExportOptions{})
	chain := string(unzipBody(t, pack, "chain.json"))
	if !strings.Contains(chain, `"lines": 1`) || !strings.Contains(chain, `"ok": true`) {
		t.Errorf("chain.json = %s, want one line that verifies", chain)
	}
	if strings.Contains(chain, "at comparison time") {
		t.Errorf("a matching ledger is reported as a mismatch: %s", chain)
	}
	// The raw address is removed from the ledger copy in the pack.
	if strings.Contains(string(unzipBody(t, pack, "ledger.jsonl")), "203.0.113.7") {
		t.Error("ledger.jsonl still carries the raw address")
	}
	if res, err := evidence.Verify(pack); err != nil || !res.OK {
		t.Fatalf("pack does not verify: %v %+v", err, res)
	}
}

// TestPackScrubsHomeFromEveryFile pins finding 11: marks.json and an excerpt's
// `where:` line carry a stored hit path, and a single-file suspect's path is
// absolute. Neither may leak the home directory just because only the rendered
// pages were scrubbed before.
func TestPackScrubsHomeFromEveryFile(t *testing.T) {
	f := newExportFixture(t)
	home := homeOf(t)
	absolute := filepath.Join(home, "Downloads", "copy", "app.js")
	f.rep.Tripwire.Hits[0].Where = absolute + ":44"
	f.rep.Tripwire.Hits[0].Excerpt = "const key = \"" + absolute + "\";"
	pack := exportBytes(t, f, ExportOptions{Now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)})

	for _, name := range []string{"marks.json", "excerpts/1.txt", "report.json"} {
		body := string(unzipBody(t, pack, name))
		if strings.Contains(body, home) {
			t.Errorf("%s carries the home directory %s", name, home)
		}
		if !strings.Contains(body, "~") {
			t.Errorf("%s does not relativise the path to ~", name)
		}
	}
}
