package dragnet

import (
	"context"
	"net/url"
	"testing"
)

// probeAnswer decides the status and body for one probed URL.
type probeAnswer func(u *url.URL) (int, string)

func runProbes(t *testing.T, answer probeAnswer) []Finding {
	t.Helper()
	base, err := url.Parse("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	get := func(_ context.Context, raw string) (int, []byte, error) {
		u, err := url.Parse(raw)
		if err != nil {
			return 0, nil, err
		}
		status, body := answer(u)
		return status, []byte(body), nil
	}
	return probeFindings(context.Background(), base, get)
}

func findingRule(fs []Finding, rule string) *Finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func TestProbeRuleIDsFromPaths(t *testing.T) {
	fs := runProbes(t, func(u *url.URL) (int, string) {
		switch u.Path {
		case "/.env":
			return 200, "API_HOST=example\n"
		case "/.git/HEAD":
			return 200, "ref: refs/heads/main\n"
		case "/actuator/env":
			return 200, `{"propertySources":[]}`
		}
		return 404, ""
	})
	for _, want := range []string{"probe.env", "probe.git-head", "probe.actuator-env"} {
		if findingRule(fs, want) == nil {
			t.Errorf("no finding with rule %s; findings=%+v", want, fs)
		}
	}
}

// Negative twin: an SPA catch-all answers /.env with the app shell, which must
// not be read as an env file.
func TestProbeEnvCatchAllNotReported(t *testing.T) {
	fs := runProbes(t, func(u *url.URL) (int, string) {
		return 200, `<!doctype html><html><body>app</body></html>`
	})
	if f := findingRule(fs, "probe.env"); f != nil {
		t.Errorf("catch-all HTML reported as an env file: %+v", f)
	}
}

func TestProbeAPIDocsIncludesAPIDocsPath(t *testing.T) {
	fs := runProbes(t, func(u *url.URL) (int, string) {
		if u.Path == "/api/docs" {
			return 200, `{"openapi":"3.0.1","paths":{"/a":{},"/b":{}}}`
		}
		return 404, ""
	})
	f := findingRule(fs, "probe.apidocs")
	if f == nil {
		t.Fatalf("API docs at /api/docs not reported; findings=%+v", fs)
	}
	if f.Severity != Medium {
		t.Errorf("api docs severity = %s, want medium", f.Severity)
	}
}

// The graphql probe sends __typename and nothing else. The answer must be a JSON
// document with data.__typename set to a string.
func TestProbeGraphQLAnonymousTypename(t *testing.T) {
	fs := runProbes(t, func(u *url.URL) (int, string) {
		if u.Path != "/graphql" {
			return 404, ""
		}
		if q := u.Query().Get("query"); q != "{__typename}" {
			return 400, `{"errors":[{"message":"unexpected query"}]}`
		}
		return 200, `{"data":{"__typename":"Query"}}`
	})
	f := findingRule(fs, "probe.graphql")
	if f == nil {
		t.Fatalf("anonymous __typename answer not reported; findings=%+v", fs)
	}
	if f.Severity != Low || f.Category != CatEndpoints {
		t.Errorf("graphql finding = %s %s, want low endpoints", f.Severity, f.Category)
	}
}

// Negative twins: none of these is a GraphQL server answering anonymous queries.
func TestProbeGraphQLNegatives(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"spa catch-all html", 200, `<!doctype html><html><body>app</body></html>`},
		{"errors only", 200, `{"errors":[{"message":"Must provide query string."}]}`},
		{"null typename", 200, `{"data":{"__typename":null}}`},
		{"non-string typename", 200, `{"data":{"__typename":1}}`},
		{"auth refused", 401, `{"data":{"__typename":"Query"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := runProbes(t, func(u *url.URL) (int, string) {
				if u.Path == "/graphql" {
					return tc.status, tc.body
				}
				return 404, ""
			})
			if f := findingRule(fs, "probe.graphql"); f != nil {
				t.Errorf("reported as graphql: %+v", f)
			}
		})
	}
}
