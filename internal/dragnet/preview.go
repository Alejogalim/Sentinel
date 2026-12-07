package dragnet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A scan with a model reads a handful of small source files, never the whole
// tree: one focused snippet per request is what keeps the model from inventing
// findings. These bounds are the scan's, and its consent preview shares them.
const (
	maxTriageFiles = 3
	maxTriageBytes = 32 << 10
)

// folderRead is what one walk of a source tree produced. ScanFolderWith and
// PreviewFolder both start here, so the preview covers the same files and sees
// the same findings the scan would.
type folderRead struct {
	abs      string
	notes    []string
	findings []Finding
	files    int
	bytes    int64
	// movable marks the modules a move_to_server fix can carry, by file.
	movable map[string]bool
}

// readFolder walks the tree once, applying the rules. Nothing here calls a
// model, so it is safe to run before the user has consented to anything.
func readFolder(ctx context.Context, root string) (folderRead, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return folderRead{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return folderRead{}, err
	}
	if !info.IsDir() {
		return folderRead{}, fmt.Errorf("%s is not a folder", abs)
	}

	out := folderRead{abs: abs, movable: map[string]bool{}}
	ignore := loadGitignore(abs)
	out.notes = append(out.notes, "stack: "+detectStack(abs))

	err = filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip, don't fail the scan
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(abs, path)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if shouldSkipDir(d.Name(), rel, ignore) {
				return filepath.SkipDir
			}
			return nil
		}
		if ignore(rel) {
			return nil
		}
		if !textExt(filepath.Ext(path)) {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > maxFileBytes {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		out.files++
		out.bytes += int64(len(body))

		if filepath.Ext(path) == ".map" {
			out.findings = append(out.findings, Finding{
				Severity: High,
				Category: CatSourcemap,
				Location: Location{File: filepath.ToSlash(rel)},
				Evidence: "committed source map: " + filepath.Base(path),
				Why:      "A shipped source map restores your original source for anyone who asks.",
				Fix:      "Stop committing maps; upload them to your error tracker only.",
				Autofix:  true,
			})
			return nil
		}
		if movableLogicModule(filepath.ToSlash(rel), string(body)) {
			out.movable[filepath.ToSlash(rel)] = true
		}
		found := analyzeText(string(body), kindOf(rel), func(line int) Location {
			return Location{File: filepath.ToSlash(rel), Line: line}
		})
		found = append(found, configFindings(rel, string(body), func(line int) Location {
			return Location{File: filepath.ToSlash(rel), Line: line}
		})...)
		// The decision table is a second read of the same file, so it speaks only
		// where the keyword rules said nothing about logic: one file, one logic finding.
		if decisionTables && !hasCategory(found, CatLogic) {
			found = append(found, decisionTableFindings(filepath.ToSlash(rel), string(body), func(line int) Location {
				return Location{File: filepath.ToSlash(rel), Line: line}
			})...)
		}
		// Build output is regenerated, so patching it would be a lie: the next
		// build restores the leak. The fix belongs in the source that produced it.
		if isBuildOutput(rel) {
			for i := range found {
				found[i].Autofix = false
			}
		}
		out.findings = append(out.findings, found...)
		return nil
	})
	if err != nil {
		return out, err
	}
	out.findings = preferMovable(out.findings, out.movable)
	return out, nil
}

// folderSource is one file's text as triage would read it.
type folderSource struct {
	rel  string
	text string
}

// triagePlan is the one place a folder scan decides which bodies to hand a
// model, in report order. ScanFolderWith and PreviewFolder both walk it, so the
// preview cannot list a different set than the scan sends.
//
// A file with no text is skipped without spending budget; a minified file
// spends a slot but is not sent, because a bundle is one enormous line and a
// bad prompt. What a model does with the rest (and whether it fails) is the
// scan's business, not the plan's.
func triagePlan(abs string, findings []Finding) []folderSource {
	var plan []folderSource
	sent := map[string]bool{}
	for _, f := range findings {
		if len(plan) >= maxTriageFiles {
			break
		}
		if f.Category != CatLogic && f.Category != CatPrompt {
			continue
		}
		if f.Location.File == "" || sent[f.Location.File] {
			continue
		}
		// The request carries one file, so a second finding in it would send the
		// same body twice; triage already reads the whole body either way.
		sent[f.Location.File] = true
		body, err := os.ReadFile(filepath.Join(abs, filepath.FromSlash(f.Location.File)))
		if err != nil || len(body) > maxTriageBytes || strings.TrimSpace(string(body)) == "" {
			continue
		}
		plan = append(plan, folderSource{rel: f.Location.File, text: string(body)})
	}
	return plan
}

// PreviewURL returns the consent a URL scan would ask for: every body the scan
// would send to a model, redacted exactly as it would arrive. It fetches the
// page and its scripts, so it costs one read of the app and no model call.
func PreviewURL(ctx context.Context, target string) (Consent, error) {
	in, err := readURL(ctx, target, Options{})
	if err != nil {
		return Consent{}, err
	}
	return previewBody(TriageRequest{Text: in.page, URL: in.target})
}

// PreviewFolder is PreviewURL for a source tree: the rules run locally to pick
// the same files the scan would triage, then each is redacted into a preview.
func PreviewFolder(ctx context.Context, root string) (Consent, error) {
	read, err := readFolder(ctx, root)
	if err != nil {
		return Consent{}, err
	}
	merged := Consent{Chunks: []ConsentChunk{}}
	for _, src := range triagePlan(read.abs, read.findings) {
		con, err := previewBody(TriageRequest{Text: src.text, File: src.rel})
		if err != nil {
			return Consent{}, err
		}
		mergeConsent(&merged, con)
	}
	return merged, nil
}

// previewBody redacts one body and numbers its chunks from zero. The chunks
// slice is never nil: the JSON contract is an array, and the screen reads it
// as one.
func previewBody(req TriageRequest) (Consent, error) {
	con := Consent{Chunks: []ConsentChunk{}}
	if isMinified(req.Text) {
		return con, nil // nothing would leave the machine
	}
	con, _, err := Prepare(req)
	if err != nil {
		return Consent{Chunks: []ConsentChunk{}}, err
	}
	if con.Chunks == nil {
		con.Chunks = []ConsentChunk{}
	}
	return con, nil
}

// mergeConsent appends next's chunks to merged, renumbering the indexes so a
// list keyed by index stays unique. Line numbers stay the source's own.
func mergeConsent(merged *Consent, next Consent) {
	merged.Redactions += next.Redactions
	for _, ch := range next.Chunks {
		ch.Index = len(merged.Chunks)
		merged.Chunks = append(merged.Chunks, ch)
	}
}

// --- scan over the shared walk ---------------------------------------------

// ScanFolderWith is ScanFolder plus optional AI triage. Both share readFolder
// with PreviewFolder, so the preview can never describe a different set of
// bodies than the scan sends.
func ScanFolderWith(ctx context.Context, root string, opts Options) (Report, error) {
	started := time.Now()
	read, err := readFolder(ctx, root)
	if err != nil {
		return Report{}, err
	}

	rep := Report{
		Target:    read.abs,
		Kind:      "folder",
		ScannedAt: started.UTC(),
		Files:     read.files,
		Bytes:     read.bytes,
		Notes:     read.notes,
		Findings:  read.findings,
	}

	if opts.AI != nil || opts.Collect != nil {
		for _, src := range triagePlan(read.abs, rep.Findings) {
			extra, note := triageText(ctx, opts, src.text, "", src.rel, rep.Findings)
			rep.Findings = append(rep.Findings, extra...)
			if note != "" {
				rep.Notes = append(rep.Notes, note)
			}
		}
	}

	finish(&rep, started)
	return rep, nil
}
