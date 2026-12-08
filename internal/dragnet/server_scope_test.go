package dragnet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// serverScopeBody carries one of every leak the rules know, plus a key. Written
// into a client folder it is a leak; written under server/ or api/ only the key
// is one, because a browser never receives those files.
const serverScopeBody = `export const SYSTEM = "You are StudyForge's tutor, patient and clear"
export const orders = () => fetch("/api/orders")
export const interval = (ease, grade) => (grade === "again" ? 1 : ease * 2) // again hard good easy
export const OPENAI = "sk-proj-0123456789abcdefghij"
console.log("debug")
`

// A folder scan reports client-exposure categories only for code a browser can
// receive. Secrets are reported wherever they sit.
func TestFolderScanOnlyReportsClientExposureInClientCode(t *testing.T) {
	files := map[string]string{
		"src/app.ts":           serverScopeBody,
		"server/prompts.ts":    serverScopeBody,
		"server/cards.ts":      serverScopeBody,
		"api/main.ts":          serverScopeBody,
		"src/bundle.js.map":    `{"version":3}`,
		"server/bundle.js.map": `{"version":3}`,
	}
	root := writeTree(t, files)
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	clientCats := map[Category]bool{}
	serverSecrets := 0
	for _, f := range rep.Findings {
		top := strings.SplitN(f.Location.File, "/", 2)[0]
		switch top {
		case "server", "api":
			if f.Category != CatSecret {
				t.Errorf("server-side file reported %s: %+v", f.Category, f)
				continue
			}
			serverSecrets++
		case "src":
			clientCats[f.Category] = true
		}
	}
	if serverSecrets != 3 {
		t.Errorf("secrets under server/ and api/ = %d, want 3 (one per file)", serverSecrets)
	}
	for _, want := range []Category{CatSecret, CatPrompt, CatEndpoints, CatLogic, CatDebug, CatSourcemap} {
		if !clientCats[want] {
			t.Errorf("client file produced no %s finding; got %v", want, byCategory(rep.Findings))
		}
	}

	// Removing the server copies must not change what the client copy reports:
	// fingerprints are the ids an agent keeps across re-scans.
	clientOnly := writeTree(t, map[string]string{
		"src/app.ts":        serverScopeBody,
		"src/bundle.js.map": `{"version":3}`,
	})
	solo, err := ScanFolder(context.Background(), clientOnly)
	if err != nil {
		t.Fatalf("scan client-only: %v", err)
	}
	if got, want := fingerprints(srcFindings(rep.Findings)), fingerprints(solo.Findings); got != want {
		t.Errorf("client findings changed when server copies were added:\n got %s\nwant %s", got, want)
	}
}

// A URL scan reads what the browser receives, so a script whose path names a
// server segment is still a client bundle and keeps its findings.
func TestURLScanKeepsServerSegmentAssets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><script src="/server/app.js"></script></html>`)
		case "/server/app.js":
			fmt.Fprint(w, serverScopeBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rep, err := ScanURL(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := map[Category]bool{}
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.Location.URL, "/server/app.js") {
			got[f.Category] = true
		}
	}
	for _, want := range []Category{CatSecret, CatPrompt, CatEndpoints, CatLogic, CatDebug} {
		if !got[want] {
			t.Errorf("URL scan lost %s on /server/app.js; got %v", want, byCategory(rep.Findings))
		}
	}
}

func srcFindings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if strings.HasPrefix(f.Location.File, "src/") {
			out = append(out, f)
		}
	}
	return out
}

func fingerprints(fs []Finding) string {
	var fp []string
	for _, f := range fs {
		fp = append(fp, Fingerprint(f)+" "+string(f.Category)+" "+f.Location.String())
	}
	sort.Strings(fp)
	return strings.Join(fp, "\n")
}
