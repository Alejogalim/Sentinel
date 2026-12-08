package dragnet

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"testing"
)

type probeTestResp struct {
	status int
	body   string
}

// probeTestGet serves canned responses by path and records every requested URL.
// Paths not listed answer 404. Requests that leave the origin root fail the test.
func probeTestGet(t *testing.T, resp map[string]probeTestResp, fail bool, seen *[]string) func(context.Context, string) (int, []byte, error) {
	return func(_ context.Context, u string) (int, []byte, error) {
		*seen = append(*seen, u)
		if !strings.HasPrefix(u, "https://app.example.com/") || strings.Contains(u, "/some") {
			t.Errorf("probe left the origin root: %s", u)
		}
		if fail {
			return 0, nil, errors.New("timeout")
		}
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("bad probe URL %q: %v", u, err)
		}
		r, ok := resp[parsed.Path]
		if !ok {
			return 404, nil, nil
		}
		return r.status, []byte(r.body), nil
	}
}

func TestProbeFindingsTable(t *testing.T) {
	secret := "real" + strings.Repeat("Ab3", 6)
	spa := probeTestResp{200, "<!doctype html><html><body><div id=app></div></body></html>"}
	spaAll := map[string]probeTestResp{}
	for _, p := range []string{"/.env", "/.env.production", "/.git/HEAD", "/.git/config", "/.DS_Store", "/.npmrc",
		"/terraform.tfstate", "/backup.zip", "/backup.sql", "/dump.sql", "/db.sqlite", "/server-status",
		"/actuator/env", "/phpinfo.php", "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs"} {
		spaAll[p] = spa
	}
	cases := []struct {
		name  string
		resp  map[string]probeTestResp
		want  []string // "severity url", sorted
		leaks string   // text that must never appear in evidence
	}{
		{"env file served", map[string]probeTestResp{"/.env": {200, "APP_KEY=" + secret + "\nDB_HOST=db\n"}},
			[]string{"critical https://app.example.com/.env"}, secret},
		{"env file behind 403", map[string]probeTestResp{"/.env": {403, "APP_KEY=" + secret + "\n"}}, nil, ""},
		{"spa answers every path with the app shell", spaAll, nil, ""},
		{"git head served", map[string]probeTestResp{"/.git/HEAD": {200, "ref: refs/heads/main\n"}},
			[]string{"critical https://app.example.com/.git/HEAD"}, ""},
		{"git config without core section", map[string]probeTestResp{"/.git/config": {200, "[remote \"origin\"]"}}, nil, ""},
		{"phpinfo page allows html", map[string]probeTestResp{"/phpinfo.php": {200, "<html><body><h1>PHP Version 8.2</h1></body></html>"}},
			[]string{"high https://app.example.com/phpinfo.php"}, ""},
		{"ds store served", map[string]probeTestResp{"/.DS_Store": {200, "\x00\x00\x00\x01Bud1rest"}},
			[]string{"high https://app.example.com/.DS_Store"}, ""},
		{"zip archive served", map[string]probeTestResp{"/backup.zip": {200, "PK\x03\x04archive"}},
			[]string{"high https://app.example.com/backup.zip"}, ""},
		{"spring env dump served", map[string]probeTestResp{"/actuator/env": {200, `{"activeProfiles":[],"propertySources":[]}`}},
			[]string{"high https://app.example.com/actuator/env"}, ""},
		{"api docs with paths are one endpoint map finding", map[string]probeTestResp{
			"/openapi.json": {200, `{"openapi":"3.0.1","paths":{"/a":{},"/b":{}}}`},
		}, []string{"medium https://app.example.com/openapi.json"}, ""},
		{"swagger 2 docs under its own path", map[string]probeTestResp{
			"/swagger.json": {200, `{"swagger":"2.0","paths":{}}`},
		}, []string{"medium https://app.example.com/swagger.json"}, ""},
		{"api docs inside an html page are not docs", map[string]probeTestResp{
			"/api-docs": {200, `<html><script>{"openapi":"3.0.1"}</script></html>`},
		}, nil, ""}}
	base, err := url.Parse("https://app.example.com/some/path")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen []string
			got := probeFindings(context.Background(), base, probeTestGet(t, tc.resp, false, &seen))
			var keys []string
			for _, f := range got {
				keys = append(keys, fmt.Sprintf("%s %s", f.Severity, f.Location.URL))
				if f.Autofix {
					t.Errorf("autofix must be false: %+v", f)
				}
				if tc.leaks != "" && strings.Contains(f.Evidence, tc.leaks) {
					t.Errorf("evidence leaks body content: %q", f.Evidence)
				}
			}
			sort.Strings(keys)
			want := append([]string(nil), tc.want...)
			sort.Strings(want)
			if strings.Join(keys, "\n") != strings.Join(want, "\n") {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(keys, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

func TestProbeFindingsStopsOnCancel(t *testing.T) {
	base, err := url.Parse("https://app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	got := probeFindings(ctx, base, func(context.Context, string) (int, []byte, error) {
		calls++
		return 200, []byte("APP_KEY=x\n"), nil
	})
	if calls != 0 || len(got) != 0 {
		t.Fatalf("canceled context: %d calls, %d findings; want none", calls, len(got))
	}
}

func TestProbeFindingsNetworkError(t *testing.T) {
	base, err := url.Parse("https://app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	resp := map[string]probeTestResp{"/.env": {200, "APP_KEY=" + "real" + strings.Repeat("Ab3", 6) + "\n"}}
	var seen []string
	got := probeFindings(context.Background(), base, probeTestGet(t, resp, true, &seen))
	if len(got) != 0 {
		t.Fatalf("every request errors: got %d findings, want none", len(got))
	}
}
