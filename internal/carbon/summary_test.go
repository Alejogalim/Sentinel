package carbon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func goLog(target, variant string, n int, m GoMetrics) RunLog {
	start := time.Date(2026, 12, 6, 15, 4, 5, 0, time.UTC)
	tool := Tool{Name: "go build", Version: "go1.27.4"}
	if variant == "hardened" {
		tool = Tool{Name: "garble", Version: "v0.18.0"}
	}
	return RunLog{
		V:        2,
		Kind:     "go",
		Target:   target,
		Variant:  variant,
		N:        n,
		Started:  start,
		Finished: start.Add(time.Duration(m.BuildSeconds * float64(time.Second))),
		Tool:     tool,
		Go:       &m,
	}
}

func jsLog(target, model, variant string, n int, passed int, tokensIn, tokensOut int, seconds float64, capped bool) RunLog {
	start := time.Date(2026, 12, 6, 15, 4, 5, 0, time.UTC)
	tool := Tool{Name: "esbuild", Version: "0.24.0"}
	if variant == "hardened" {
		tool = Tool{Name: "javascript-obfuscator", Version: "4.1.1"}
	}
	return RunLog{
		V:        2,
		Kind:     "js",
		Target:   target,
		Variant:  variant,
		N:        n,
		Started:  start,
		Finished: start.Add(time.Duration(seconds * float64(time.Second))),
		Tool:     tool,
		JS: &JSMetrics{
			BundleBytes:     10_000,
			Model:           model,
			Vectors:         50,
			Passed:          passed,
			Success:         passed == 50,
			MaxTokens:       12_000,
			BudgetExhausted: capped,
			TokensIn:        tokensIn,
			TokensOut:       tokensOut,
			Seconds:         seconds,
		},
	}
}

func rowFor(t *testing.T, rows []Row, kind, target, metric string) Row {
	t.Helper()
	for _, r := range rows {
		if r.Kind == kind && r.Target == target && r.Metric == metric {
			return r
		}
	}
	t.Fatalf("no row for %s/%s/%q in %+v", kind, target, metric, rows)
	return Row{}
}

func TestSummarizeGoRows(t *testing.T) {
	logs := []RunLog{
		// Two plain Go runs so the mean and the spread are both exercised.
		goLog("sentinel-perimeter", "plain", 1, GoMetrics{
			SizeBytes: 5_000_000, Symbols: 900, SourceNames: 100, NamesRecovered: 80,
			SourceStrings: 100, StringsRecovered: 50, BuildSeconds: 1.2, BaselineExcluded: 10,
		}),
		goLog("sentinel-perimeter", "plain", 2, GoMetrics{
			SizeBytes: 5_200_000, Symbols: 920, SourceNames: 100, NamesRecovered: 82,
			SourceStrings: 100, StringsRecovered: 54, BuildSeconds: 1.4, BaselineExcluded: 10,
		}),
		goLog("sentinel-perimeter", "hardened", 1, GoMetrics{
			SizeBytes: 4_000_000, Symbols: 40, SourceNames: 100, NamesRecovered: 10,
			SourceStrings: 100, StringsRecovered: 5, BuildSeconds: 2.6, BaselineExcluded: 10,
		}),
		// An errored run measured nothing and must not move any number.
		{V: 2, Kind: "go", Target: "sentinel-perimeter", Variant: "plain", N: 3,
			Error: "garble: build failed",
			Go: &GoMetrics{SizeBytes: 99_000_000, Symbols: 10_000, SourceNames: 100, NamesRecovered: 100,
				SourceStrings: 100, StringsRecovered: 100, BuildSeconds: 99}},
		// A v1 log predates the review fixes: ignored outright.
		{V: 1, Kind: "go", Target: "sentinel-perimeter", Variant: "plain", N: 4,
			Go: &GoMetrics{SizeBytes: 77_000_000, SourceNames: 1, NamesRecovered: 1, SourceStrings: 1, StringsRecovered: 1}},
	}

	rows := Summarize(logs)
	if len(rows) != 4 {
		t.Fatalf("got %d rows, want 4 (nm symbols is no longer a row): %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.Metric == "nm symbols" {
			t.Fatalf("nm symbols row still present: %+v", r)
		}
	}

	size := rowFor(t, rows, "go", "sentinel-perimeter", "Binary size")
	if size.Plain != 5.1 || size.Hardened != 4 {
		t.Errorf("size plain/hardened = %v/%v, want 5.1/4", size.Plain, size.Hardened)
	}
	if size.PlainMin != 5.0 || size.PlainMax != 5.2 {
		t.Errorf("size spread = %v..%v, want 5.0..5.2", size.PlainMin, size.PlainMax)
	}
	if size.N != 3 || size.PlainN != 2 || size.HardenedN != 1 {
		t.Errorf("size n = %d (%d+%d), want 3 (2+1)", size.N, size.PlainN, size.HardenedN)
	}
	if size.Unit != "MB" || size.Better != "lower" {
		t.Errorf("size unit/better = %q/%q, want MB/lower", size.Unit, size.Better)
	}
	if size.PlainTool != "go build go1.27.4" || size.HardenedTool != "garble v0.18.0" {
		t.Errorf("tools = %q/%q", size.PlainTool, size.HardenedTool)
	}
	if size.BaselineExcluded != 10 {
		t.Errorf("baseline excluded = %d, want 10", size.BaselineExcluded)
	}

	names := rowFor(t, rows, "go", "sentinel-perimeter", "Source names recovered")
	if names.Plain != 81 || names.Hardened != 10 {
		t.Errorf("names recovered = %v/%v, want 81/10", names.Plain, names.Hardened)
	}
	if names.Unit != "%" {
		t.Errorf("names unit = %q, want %%", names.Unit)
	}

	stringsRow := rowFor(t, rows, "go", "sentinel-perimeter", "String literals recovered")
	if stringsRow.Plain != 52 || stringsRow.Hardened != 5 {
		t.Errorf("strings recovered = %v/%v, want 52/5", stringsRow.Plain, stringsRow.Hardened)
	}

	build := rowFor(t, rows, "go", "sentinel-perimeter", "Build time")
	if build.Plain != 1.3 || build.Hardened != 2.6 {
		t.Errorf("build time = %v/%v, want 1.3/2.6", build.Plain, build.Hardened)
	}
}

func TestSummarizeJSRowsAndGroups(t *testing.T) {
	var logs []RunLog
	// Model A: 5 plain runs (4 rebuilt the function exactly) and 5 hardened
	// runs, 3 of which hit the token cap.
	for i := 1; i <= 5; i++ {
		passed := 50
		if i == 5 {
			passed = 47
		}
		logs = append(logs, jsLog("tradequote-pricing", "model-a", "plain", i, passed, 1200, 300, 8, false))
	}
	for i := 1; i <= 5; i++ {
		logs = append(logs, jsLog("tradequote-pricing", "model-a", "hardened", i, i-1, 3400, 700, 14, i <= 3))
	}
	// Model B: one run each side. Its numbers must never be merged into model A.
	logs = append(logs,
		jsLog("tradequote-pricing", "model-b", "plain", 1, 10, 900, 200, 5, false),
		jsLog("tradequote-pricing", "model-b", "hardened", 1, 0, 950, 250, 6, true),
	)

	rows := Summarize(logs)
	var modelA, modelB []Row
	for _, r := range rows {
		switch r.Model {
		case "model-a":
			modelA = append(modelA, r)
		case "model-b":
			modelB = append(modelB, r)
		}
	}
	if len(modelA) != 5 || len(modelB) != 5 {
		t.Fatalf("got %d rows for model-a and %d for model-b, want 5 each: %+v", len(modelA), len(modelB), rows)
	}

	success := rowFor(t, modelA, "js", "tradequote-pricing", "Reconstruction success")
	if success.Plain != 80 || success.Hardened != 0 {
		t.Errorf("success rate = %v/%v, want 80/0", success.Plain, success.Hardened)
	}
	if success.N != 10 || success.PlainN != 5 || success.HardenedN != 5 {
		t.Errorf("success n = %d (%d+%d), want 10 (5+5)", success.N, success.PlainN, success.HardenedN)
	}

	vectors := rowFor(t, modelA, "js", "tradequote-pricing", "Vectors passed")
	// plain: (50*4 + 47)/5 = 49.4
	if vectors.Plain != 49.4 || vectors.Hardened != 2 {
		t.Errorf("vectors = %v/%v, want 49.4/2", vectors.Plain, vectors.Hardened)
	}
	if vectors.PlainMin != 47 || vectors.PlainMax != 50 {
		t.Errorf("vectors spread = %v..%v, want 47..50", vectors.PlainMin, vectors.PlainMax)
	}

	tokensOut := rowFor(t, modelA, "js", "tradequote-pricing", "Tokens out")
	if tokensOut.Plain != 300 || tokensOut.Hardened != 700 || tokensOut.Better != "higher" {
		t.Errorf("tokens out = %v/%v better=%q", tokensOut.Plain, tokensOut.Hardened, tokensOut.Better)
	}
	if tokensOut.MaxTokens != 12_000 {
		t.Errorf("max tokens = %d, want 12000", tokensOut.MaxTokens)
	}
	if tokensOut.HardenedCapped != 3 || tokensOut.PlainCapped != 0 {
		t.Errorf("capped = %d plain / %d hardened, want 0/3", tokensOut.PlainCapped, tokensOut.HardenedCapped)
	}

	// Model B's single pair is its own group.
	bSuccess := rowFor(t, modelB, "js", "tradequote-pricing", "Reconstruction success")
	if bSuccess.Plain != 0 || bSuccess.Hardened != 0 {
		t.Errorf("model B success = %v/%v, want 0/0", bSuccess.Plain, bSuccess.Hardened)
	}
	if bSuccess.N != 2 {
		t.Errorf("model B n = %d, want 2", bSuccess.N)
	}

	// Rows are grouped Go first then JS; within JS, model-a before model-b.
	if rows[0].Kind != "js" || rows[0].Model != "model-a" || rows[len(rows)-1].Model != "model-b" {
		t.Errorf("row order = %q/%q .. %q/%q", rows[0].Kind, rows[0].Model, rows[len(rows)-1].Kind, rows[len(rows)-1].Model)
	}
}

func TestSummarizeHalfMeasuredPairAndErrors(t *testing.T) {
	logs := []RunLog{
		goLog("only-plain", "plain", 1, GoMetrics{SizeBytes: 1_000_000, SourceNames: 10, NamesRecovered: 5, SourceStrings: 10, StringsRecovered: 5}),
	}
	if rows := Summarize(logs); len(rows) != 0 {
		t.Fatalf("got %+v, want no rows while the hardened side is missing", rows)
	}
	if got := CountErrors(logs); got != 0 {
		t.Fatalf("CountErrors = %d, want 0", got)
	}
	logs = append(logs, RunLog{V: 2, Kind: "go", Target: "only-plain", Variant: "hardened", Error: "boom"})
	if got := CountErrors(logs); got != 1 {
		t.Fatalf("CountErrors = %d, want 1", got)
	}
	// A v1 error is not a V=2 measurement and is not counted.
	logs = append(logs, RunLog{V: 1, Kind: "go", Target: "only-plain", Variant: "hardened", Error: "old"})
	if got := CountErrors(logs); got != 1 {
		t.Fatalf("CountErrors = %d with a v1 error added, want 1", got)
	}
}

func TestLoadLogsSkipsAndReports(t *testing.T) {
	dir := t.TempDir()
	good := goLog("t", "plain", 1, GoMetrics{SizeBytes: 1_000_000, Symbols: 3})
	b, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20261206T150405Z-go-t-plain-1.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	js := jsLog("pricing", "m", "hardened", 1, 3, 10, 20, 1.5, false)
	b, err = json.Marshal(js)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20261206T150405Z-js-pricing-hardened-1.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	// A v1 log is readable but predates the review fixes: skipped, not reported.
	old := goLog("t", "plain", 2, GoMetrics{SizeBytes: 2_000_000})
	old.V = 1
	b, err = json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20261206T150500Z-go-t-plain-2.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	// Not a log: skipped silently.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A broken log is reported, and the good ones still load.
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	logs, err := LoadLogs(dir)
	if err == nil {
		t.Fatal("LoadLogs on a directory with a broken log = nil error, want a reported problem")
	}
	if len(logs) != 2 {
		t.Fatalf("LoadLogs returned %d logs, want the 2 readable V=2 ones (v1 skipped)", len(logs))
	}
	if want := "broken.json"; !containsText(err.Error(), want) {
		t.Errorf("error %q does not name %q", err, want)
	}

	if logs, err := LoadLogs(filepath.Join(dir, "does-not-exist")); err != nil || logs != nil {
		t.Fatalf("LoadLogs on a missing dir = %v, %v; want nil, nil", logs, err)
	}
}

func containsText(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
