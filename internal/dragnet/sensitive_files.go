package dragnet

import (
	"path/filepath"
	"regexp"
	"strings"
)

// sensitiveFileFindings flags a committed file whose name marks it as a
// credential, key, database or backup. It never reads content. Gitignored files
// are not shipped by git, so they are skipped; so are empty files and
// templates, test fixtures and dependency folders.
func sensitiveFileFindings(rel string, size int64, gitignored bool) []Finding {
	if gitignored || size == 0 {
		return nil
	}
	base := strings.ToLower(filepath.Base(rel))
	inPublic := false
	for _, d := range strings.Split(strings.ToLower(filepath.ToSlash(filepath.Dir(rel))), "/") {
		if sensPublicDir[d] {
			inPublic = true
		}
	}
	if sensTemplateName(base) || !sensNameMatch(base, inPublic) {
		return nil
	}
	sev := High
	for _, d := range strings.Split(strings.ToLower(filepath.ToSlash(filepath.Dir(rel))), "/") {
		if sensSkipDir[d] {
			return nil
		}
		if sensPublicDir[d] {
			sev = Critical
		}
	}
	return []Finding{{
		Severity: sev,
		Category: CatSecret,
		Location: Location{File: rel},
		Evidence: redactEvidence("committed sensitive file: " + filepath.Base(rel)),
		Why:      "Anything committed stays in git history even after deletion, and every clone gets it. A file in a public folder is also served to every visitor.",
		Fix:      "Remove it from the repo with git rm --cached, add it to .gitignore, and rotate any secret it held.",
		Autofix:  false,
	}}
}

var (
	sensEnvRe = regexp.MustCompile(`^\.env(\..+)?$`)
	sensSvcRe = regexp.MustCompile(`^service-?account.*\.json$`)
)

var (
	sensExact = map[string]bool{
		"id_rsa": true, "id_ed25519": true, "credentials.json": true,
		".npmrc": true, ".pypirc": true, ".netrc": true, ".htpasswd": true, ".ds_store": true,
	}
	sensExt = map[string]bool{
		".pem": true, ".p12": true, ".pfx": true, ".jks": true, ".keystore": true, ".kdbx": true,
		".tfstate": true, ".tfvars": true, ".sql": true, ".sqlite": true, ".sqlite3": true, ".db": true,
		".bak": true, ".old": true, ".orig": true, ".zip": true, ".tar": true, ".tgz": true, ".7z": true,
	}
	sensSkipDir   = map[string]bool{"node_modules": true, "test": true, "tests": true, "__tests__": true, "fixtures": true, "testdata": true, "migrations": true, "migrate": true, "seeds": true, "seed": true}
	sensPublicDir = map[string]bool{"public": true, "static": true, "www": true, "wwwroot": true}
	sensTemplate  = []string{".example", ".sample", ".template"}
)

// sensAmbiguousExt are extensions that are ordinary project files most of the time
// (schema migrations, release archives): they only count when the name says
// dump, backup or export, or when the file sits in a folder the web server serves.
var sensAmbiguousExt = map[string]bool{".sql": true, ".zip": true, ".tar": true, ".tgz": true, ".7z": true}

var sensDumpWords = []string{"dump", "backup", "export", "snapshot", "prod", "secret", "credential", "database", "full"}

func sensNameMatch(base string, inPublic bool) bool {
	if sensEnvRe.MatchString(base) || sensExact[base] || sensSvcRe.MatchString(base) {
		return true
	}
	ext := filepath.Ext(base)
	if !sensExt[ext] {
		return false
	}
	if !sensAmbiguousExt[ext] || inPublic {
		return true
	}
	for _, w := range sensDumpWords {
		if strings.Contains(base, w) {
			return true
		}
	}
	return false
}

func sensTemplateName(base string) bool {
	for _, s := range sensTemplate {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}
