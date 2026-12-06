package adversary

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// Fix is one reviewable change the simulation can make to a folder target.
// It is built to be applied as a unit: Fixes are shown as diffs, then either
// all of them land or none do.
type Fix struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Kind       string   `json:"kind"`
	Summary    string   `json:"summary"`
	FindingIDs []string `json:"findingIds"`
	Path       string   `json:"path"`
	Files      []string `json:"files"`
	Diff       string   `json:"diff"`
}

// FixResult is what an apply reports back.
type FixResult struct {
	Applied bool     `json:"applied"`
	Files   []string `json:"files"`
	Branch  string   `json:"branch,omitempty"`
	From    string   `json:"from,omitempty"`
	Fixes   []Fix    `json:"fixes"`
}

// errNoFix marks a finding that is real but not safely patchable from here.
var errNoFix = errors.New("no automatic fix")

// Suggest returns the patches available for a report against its source root.
// Only a folder target has pathes to write; a URL-only run returns none.
func Suggest(root string, rep Report) ([]Fix, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("fix: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("fix: %s is not a folder", abs)
	}

	var out []Fix

	// Dragnet's proven patch builders cover source maps, secrets and debug
	// leftovers. Rebuild its report from the bridged findings.
	var headerFindings []string
	var drep dragnet.Report
	idsByOrigin := map[string][]string{}
	for _, f := range rep.Findings {
		if f.Category == CatHeaders {
			headerFindings = append(headerFindings, f.ID)
		}
		if f.OriginID == "" {
			continue
		}
		cat, ok := backCategory(f.Category)
		if !ok {
			continue
		}
		drep.Findings = append(drep.Findings, dragnet.Finding{
			ID:       f.OriginID,
			Severity: backSeverity(f.Severity),
			Category: cat,
			Location: dragnet.Location{URL: f.Location.URL, File: f.Location.File, Line: f.Location.Line},
			Evidence: f.Evidence,
			Why:      f.Impact,
			Fix:      f.Fix,
			Autofix:  true,
		})
		idsByOrigin[f.OriginID] = append(idsByOrigin[f.OriginID], f.ID)
	}
	if len(drep.Findings) > 0 {
		drep.Kind = "folder"
		fixes, err := dragnet.Suggest(abs, drep)
		if err != nil {
			return nil, err
		}
		for _, fx := range fixes {
			out = append(out, Fix{
				ID:         fmt.Sprintf("FX-%03d", len(out)+1),
				Title:      fx.Title,
				Kind:       fx.Kind,
				Summary:    "Dragnet's proven patch for this finding, rebuilt against the files on disk now.",
				FindingIDs: idsByOrigin[fx.FindingID],
				Path:       fx.Path,
				Files:      fx.Files,
				Diff:       fx.Diff,
			})
		}
	}

	if len(headerFindings) > 0 {
		fx, err := headerFix(abs, headerFindings)
		switch {
		case errors.Is(err, errNoFix):
			// Nothing to wrap, or already wrapped: the finding still stands as
			// advisory text.
		case err != nil:
			return nil, err
		default:
			out = append(out, fx)
		}
	}
	for i := range out {
		out[i].ID = fmt.Sprintf("FX-%03d", i+1)
	}
	return out, nil
}

var (
	handlerFieldRe = regexp.MustCompile(`(?m)^([ \t]*Handler:[ \t]*)([^\n,]+),[ \t]*$`)
	listenRe       = regexp.MustCompile(`(?m)http\.ListenAndServe\(([^,\n]+),\s*([^)\n]+)\)`)
	pkgRe          = regexp.MustCompile(`(?m)^package\s+([A-Za-z_][A-Za-z0-9_]*)`)
)

// headerFix adds a middleware file beside the Go server and wraps its handler.
// It refuses anything it cannot place exactly: a wrong guess would break the
// build, and a broken build is worse than an unfixed header.
func headerFix(root string, findingIDs []string) (Fix, error) {
	type serverFile struct {
		rel   string
		body  string
		pkg   string
		after string
	}
	var found *serverFile

	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p == root {
				return nil
			}
			switch d.Name() {
			case "vendor", "node_modules", ".git", "dist", "build", "out", "testdata":
				return filepath.SkipDir
			}
			if rel, _ := filepath.Rel(root, p); strings.Count(filepath.ToSlash(rel), "/") >= 4 {
				return filepath.SkipDir
			}
			return nil
		}
		if found != nil || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > 1<<20 {
			return nil
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		text := string(body)
		if !strings.Contains(text, "http.Server{") && !strings.Contains(text, "http.ListenAndServe(") {
			return nil
		}
		pkg := ""
		if m := pkgRe.FindStringSubmatch(text); m != nil {
			pkg = m[1]
		}
		if pkg == "" {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		after := text
		if m := handlerFieldRe.FindStringSubmatch(text); m != nil {
			if strings.Contains(m[2], "SecurityHeaders(") {
				return nil // already wrapped
			}
			after = strings.Replace(text, m[0], m[1]+"SecurityHeaders("+wrapTarget(m[2])+"),", 1)
		} else if m := listenRe.FindStringSubmatch(text); m != nil {
			if strings.Contains(m[2], "SecurityHeaders(") {
				return nil
			}
			after = strings.Replace(text, m[0],
				"http.ListenAndServe("+m[1]+", SecurityHeaders("+wrapTarget(m[2])+"))", 1)
		}
		if after == text {
			return nil
		}
		found = &serverFile{rel: filepath.ToSlash(rel), body: text, pkg: pkg, after: after}
		return nil
	})
	if err != nil {
		return Fix{}, err
	}
	if found == nil {
		return Fix{}, fmt.Errorf("%w: no Go server wiring found to wrap", errNoFix)
	}

	newRel := filepath.ToSlash(filepath.Join(filepath.Dir(found.rel), "security_headers.go"))
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(newRel))); err == nil {
		return Fix{}, fmt.Errorf("%w: %s already exists", errNoFix, newRel)
	}

	diff, files := dragnet.BuildPatch([]dragnet.Edit{
		{Path: found.rel, Before: found.body, After: found.after},
		{Path: newRel, After: headersMiddleware(found.pkg), Create: true},
	})
	if diff == "" {
		return Fix{}, fmt.Errorf("%w: nothing to change", errNoFix)
	}
	return Fix{
		Title:      "Add a security headers middleware",
		Kind:       "headers",
		Summary:    "Creates " + newRel + " and wraps the server handler, so every response carries the headers this run found missing.",
		FindingIDs: findingIDs,
		Path:       newRel,
		Files:      files,
		Diff:       diff,
	}, nil
}

// wrapTarget is the handler the generated middleware wraps. A nil handler means
// the default mux in net/http; wrapping nil would compile and then panic on the
// first request, so it is written out as what net/http actually uses.
func wrapTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "nil" {
		return "http.DefaultServeMux"
	}
	return t
}

// headersMiddleware is the file the header fix creates. The CSP allows inline
// script and style so an existing app keeps working; the comment says so.
func headersMiddleware(pkg string) string {
	return `package ` + pkg + `

import "net/http"

// SecurityHeaders adds the response headers Vantage found missing. Put it
// first in the handler chain so errors and static files carry them too.
//
// The CSP allows inline script and style because most apps already rely on
// them; tighten it to the sources this app actually uses.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}
`
}

// ApplyAll writes every fix, or none. The patches are first replayed against a
// temporary copy to prove they still match and to build one combined diff, so
// the files on disk are touched exactly once, by the same code that applies a
// Dragnet fix.
func ApplyAll(root string, fixes []Fix, branch bool) (FixResult, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return FixResult{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return FixResult{}, fmt.Errorf("fix: %w", err)
	}
	if !info.IsDir() {
		return FixResult{}, fmt.Errorf("fix: %s is not a folder", abs)
	}
	if len(fixes) == 0 {
		return FixResult{}, errors.New("fix: nothing to apply")
	}

	tmp, err := os.MkdirTemp("", "vantage-fix-")
	if err != nil {
		return FixResult{}, err
	}
	defer os.RemoveAll(tmp)

	var order []string
	copied := map[string]bool{}
	for _, fx := range fixes {
		for _, rel := range fx.Files {
			if copied[rel] {
				continue
			}
			copied[rel] = true
			order = append(order, rel)
			src := filepath.Join(abs, filepath.FromSlash(rel))
			body, err := os.ReadFile(src)
			if err != nil {
				continue // created by the patch: nothing to copy
			}
			dst := filepath.Join(tmp, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return FixResult{}, err
			}
			if err := os.WriteFile(dst, body, 0o644); err != nil {
				return FixResult{}, err
			}
		}
	}

	// Replay on the copy, in order, with the same applier the UI trusts.
	for _, fx := range fixes {
		err := dragnet.Apply(tmp, dragnet.Fix{
			FindingID: fx.ID,
			Title:     fx.Title,
			Kind:      fx.Kind,
			Path:      fx.Path,
			Diff:      fx.Diff,
			Files:     fx.Files,
		})
		if err != nil {
			return FixResult{}, fmt.Errorf("fix: %s no longer matches the files on disk: %w", fx.ID, err)
		}
	}

	var edits []dragnet.Edit
	for _, rel := range order {
		before, beforeErr := os.ReadFile(filepath.Join(abs, filepath.FromSlash(rel)))
		after, err := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		create := beforeErr != nil
		if !create && string(before) == string(after) {
			continue
		}
		edits = append(edits, dragnet.Edit{
			Path:   rel,
			Before: string(before),
			After:  string(after),
			Create: create,
		})
	}
	diff, files := dragnet.BuildPatch(edits)
	if diff == "" {
		return FixResult{Applied: false, Files: []string{}, Fixes: fixes}, nil
	}

	combined := dragnet.Fix{
		FindingID: "vantage",
		Title:     "Vantage: apply security fixes",
		Kind:      "vantage",
		Path:      files[0],
		Diff:      diff,
		Files:     files,
	}
	res := FixResult{Applied: true, Files: files, Fixes: fixes}
	if branch {
		b, from, err := dragnet.ApplyOnBranch(abs, combined)
		if err != nil {
			// A branch needs a git work tree. Say that once, in the operator's
			// words, instead of relaying git's own discovery output.
			return FixResult{}, fmt.Errorf("%w: a branch needs this folder to be a git work tree with the files committed; uncheck the branch option to write in place", err)
		}
		res.Branch, res.From = b, from
		return res, nil
	}
	if err := dragnet.Apply(abs, combined); err != nil {
		return FixResult{}, err
	}
	return res, nil
}

// backCategory maps the report's static categories back to Dragnet's, so a
// bridged finding can be handed to Dragnet.Suggest.
func backCategory(c Category) (dragnet.Category, bool) {
	switch c {
	case CatSecret:
		return dragnet.CatSecret, true
	case CatLogic:
		return dragnet.CatLogic, true
	case CatSourcemap:
		return dragnet.CatSourcemap, true
	case CatEndpoints:
		return dragnet.CatEndpoints, true
	case CatPrompt:
		return dragnet.CatPrompt, true
	case CatDebug:
		return dragnet.CatDebug, true
	}
	return "", false
}

func backSeverity(s Severity) dragnet.Severity {
	switch s {
	case Critical:
		return dragnet.Critical
	case High:
		return dragnet.High
	case Medium:
		return dragnet.Medium
	default:
		return dragnet.Low
	}
}
