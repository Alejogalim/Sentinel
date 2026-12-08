package dragnet

import "testing"

func TestSensitiveFilePrepass(t *testing.T) {
	cases := []struct {
		name       string
		rel        string
		size       int64
		gitignored bool
		want       Severity // empty means no finding
	}{
		{"env file", ".env", 10, false, High},
		{"env variant", ".env.production", 10, false, High},
		{"nested env file", "config/.env.local", 10, false, High},
		{"ssh private key", "keys/id_ed25519", 10, false, High},
		{"credentials json", "credentials.json", 10, false, High},
		{"service account json", "service-account-prod.json", 10, false, High},
		{"pem certificate key", "certs/server.pem", 10, false, High},
		{"sqlite database", "data/app.sqlite3", 10, false, High},
		{"sql dump", "db/backup.sql", 10, false, High},
		{"zip archive", "dump.zip", 10, false, High},
		{"npm config", ".npmrc", 10, false, High},
		{"finder metadata", ".DS_Store", 10, false, High},
		{"sensitive file in public folder", "public/backup.sql", 10, false, Critical},
		{"key in static folder", "static/keys/server.pem", 10, false, Critical},
		{"env in www folder", "www/.env", 10, false, Critical},
		{"gitignored env is not shipped", ".env", 10, true, ""},
		{"empty env file", ".env", 0, false, ""},
		{"env example is a template", ".env.example", 10, false, ""},
		{"env sample is a template", ".env.sample", 10, false, ""},
		{"env template is a template", "config/.env.template", 10, false, ""},
		{"env fixture under tests", "tests/fixtures/.env", 10, false, ""},
		{"env under dunder tests", "__tests__/.env", 10, false, ""},
		{"env in node_modules", "node_modules/pkg/.env", 10, false, ""},
		{"envrc is not a dotenv file", ".envrc", 10, false, ""},
		{"ordinary source file", "src/app.ts", 10, false, ""},
		{"package manifest", "package.json", 10, false, ""},
		{"database config yaml", "config/database.yml", 10, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sensitiveFileFindings(tc.rel, tc.size, tc.gitignored)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %d findings, want none: %+v", len(got), got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1", len(got))
			}
			f := got[0]
			if f.Severity != tc.want {
				t.Errorf("severity = %s, want %s", f.Severity, tc.want)
			}
			if f.Category != CatSecret || f.Location.File != tc.rel || f.Autofix {
				t.Errorf("category/location/autofix wrong: %+v", f)
			}
		})
	}
}
