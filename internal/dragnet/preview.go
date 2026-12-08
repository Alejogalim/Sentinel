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
	// skipped and ignoredFiles feed Report.Coverage.
	skipped      []Skip
	ignoredFiles int
}

// walkedFile is one text file the walk kept. Bodies are read after the walk, so
// the tooling pre-pass sees every package.json before any source file is judged.
type walkedFile struct {
	abs string
	rel string // slash-separated, relative to the scan root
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
	sentinel := loadSentinelIgnore(abs)
	out.notes = append(out.notes, "stack: "+detectStack(abs))

	var listed []walkedFile
	var asars []walkedFile
	ignoredFiles := 0
	oversized := 0
	unreadable := 0
	notShipped := map[PathClass]int{}
	err = filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip, don't fail the scan
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(abs, path)
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			// Build output is skipped for text, but a packaged app.asar inside it ships.
			if asarBuildDirs[d.Name()] && !ignore(rel+"/") {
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
		st, err := d.Info()
		if err != nil {
			return nil
		}
		if sentinel.ignored(slash, false) {
			ignoredFiles++
			return nil
		}
		if underAsarBuildDir(slash) && !isAsarFile(slash) {
			return nil
		}
		if isAsarFile(slash) {
			asars = append(asars, walkedFile{abs: path, rel: slash})
			return nil
		}
		// Keys and certificates are reported by name and size alone; their
		// contents are never read.
		out.findings = append(out.findings, sensitiveFileFindings(slash, st.Size(), false)...)
		if isLockfile(slash) || !scannable(d.Name()) {
			return nil
		}
		if st.Size() > maxFileBytes {
			oversized++
			return nil
		}
		if cls := classifyPath(slash); cls == ClassGenerated || cls == ClassVendored {
			notShipped[cls]++
			return nil
		}
		listed = append(listed, walkedFile{abs: path, rel: slash})
		return nil
	})
	if err != nil {
		return out, err
	}

	// Packaged apps ship their code inside app.asar. Each archive's text is read as
	// shipped client code, and its findings name the archive as their file.
	for _, a := range asars {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		res, err := scanAsar(a.abs, a.rel)
		if err != nil {
			out.skipped = append(out.skipped, Skip{What: a.rel, Why: "archive not read: " + err.Error(), Count: 1})
			continue
		}
		for i := range res.findings {
			res.findings[i].Autofix = false
		}
		out.findings = append(out.findings, res.findings...)
		out.files += res.files
		out.bytes += res.bytes
		if res.skipped > 0 {
			out.skipped = append(out.skipped, Skip{What: a.rel + " entries", Why: "unpacked or linked, so their bytes are not in the archive", Count: res.skipped})
		}
	}

	// One pass over the listed files settles which are terminal tooling; the rules
	// below then read each body once.
	marked := toolingMarks(listed)
	desktop := detectDesktop(abs)
	for _, f := range listed {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		body, err := os.ReadFile(f.abs)
		if err != nil {
			unreadable++
			continue
		}
		out.files++
		out.bytes += int64(len(body))

		text := string(body)
		cls := desktopShipped(desktop, f.rel, classifyPath(f.rel))
		if cls == ClassClient && isToolingFile(f.rel, body, marked) {
			cls = ClassTooling
		}
		switch cls {
		case ClassTest, ClassServer, ClassTooling:
			notShipped[cls]++
		}
		if filepath.Ext(f.rel) == ".map" {
			out.findings = append(out.findings, mapFindings(f.rel, body, cls)...)
			continue
		}
		if cls != ClassTooling && movableLogicModule(f.rel, text) {
			out.movable[f.rel] = true
		}
		found := fileFindings(f.rel, text, cls)
		// Build output is regenerated, so patching it would be a lie: the next
		// build restores the leak. The fix belongs in the source that produced it.
		if isBuildOutput(f.rel) {
			for i := range found {
				found[i].Autofix = false
			}
		}
		out.findings = append(out.findings, found...)
	}
	out.findings = preferMovable(out.findings, out.movable)

	if ignoredFiles > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d files ignored by %s", ignoredFiles, sentinelIgnoreFile))
	}
	if note := notShippedNote(notShipped); note != "" {
		out.notes = append(out.notes, note)
	}
	out.skipped = append(out.skipped, notShippedSkips(notShipped)...)
	if oversized > 0 {
		out.skipped = append(out.skipped, Skip{What: "files over the size limit", Why: "larger than the scan reads, so never opened", Count: oversized})
	}
	if unreadable > 0 {
		out.skipped = append(out.skipped, Skip{What: "unreadable files", Why: "could not be opened, so not scanned", Count: unreadable})
	}
	out.ignoredFiles = ignoredFiles
	return out, nil
}

// notShippedSkips turns the walk's set-aside counts into Coverage skips. Test,
// server and tooling files were read for secrets only; generated and vendored
// files were not read at all.
func notShippedSkips(counts map[PathClass]int) []Skip {
	var out []Skip
	for _, c := range []PathClass{ClassTest, ClassServer, ClassTooling, ClassGenerated, ClassVendored} {
		n := counts[c]
		if n == 0 {
			continue
		}
		why := "read for secrets only, not shipped to a browser"
		if c == ClassGenerated || c == ClassVendored {
			why = "build or dependency output, not read"
		}
		out = append(out, Skip{What: c.String() + " files", Why: why, Count: n})
	}
	return out
}

// npmrcMaxBytes bounds the .npmrc files read for tokens; a real one is a few lines.
const npmrcMaxBytes = 256 << 10

// fileFindings applies the rules a file's class allows. Browser code gets every
// rule. Code that never reaches a browser gets only what it can leak as a
// secret, and test or example files get their secrets one severity lower.
func fileFindings(rel, text string, cls PathClass) []Finding {
	loc := func(line int) Location { return Location{File: rel, Line: line} }
	if cls == ClassDocs {
		return namedSecretLines(text, loc)
	}
	if filepath.Base(rel) == ".npmrc" {
		if len(text) > npmrcMaxBytes {
			return nil
		}
		return namedSecretLines(text, loc)
	}
	var found []Finding
	if cls == ClassClient {
		found = analyzeFile(rel, text, kindOf(rel), loc)
		found = append(found, configFindings(rel, text, loc)...)
		// The decision table is a second read of the same file, so it speaks only
		// where the keyword rules said nothing about logic: one file, one logic finding.
		if decisionTables && !hasCategory(found, CatLogic) {
			found = append(found, decisionTableFindings(rel, text, loc)...)
		}
	} else {
		// The rules still run before the filter, so a keyword or decision-table
		// match in server code cannot leak through as a client finding.
		found = serverFindings(analyzeFile(rel, text, kindOf(rel), loc))
		found = append(found, configFindings(rel, text, loc)...)
	}
	if envFileName(rel) {
		found = append(found, envLineFindings(text, found, loc)...)
	}
	return found
}

// mapFindings is the source-map pass. A map in browser code is a leak in its own
// right; the original source a map carries is scanned for named secrets wherever
// the map sits.
func mapFindings(rel string, body []byte, cls PathClass) []Finding {
	var out []Finding
	if cls == ClassClient {
		out = append(out, Finding{
			Severity: High,
			Category: CatSourcemap,
			Location: Location{File: rel},
			Evidence: "committed source map: " + filepath.Base(rel),
			Why:      "A shipped source map restores your original source for anyone who asks.",
			Fix:      "Stop committing maps; upload them to your error tracker only.",
			Autofix:  true,
		})
	}
	return append(out, mapSourceFindings(body, Location{File: rel})...)
}

// namedSecretLines runs the named-rule secret scan over each line of a
// non-code file, where entropy guesses would only be noise.
func namedSecretLines(text string, loc func(line int) Location) []Finding {
	var out []Finding
	prev := ""
	for i, line := range strings.Split(text, "\n") {
		fs, _ := scanNamedSecrets(line, prev, loc(i+1))
		out = append(out, fs...)
		prev = line
	}
	return out
}

// envLineFindings reads a dotenv file line by line for a secret the other rules
// did not already report on that line.
func envLineFindings(text string, found []Finding, loc func(line int) Location) []Finding {
	claimed := map[int]bool{}
	for _, f := range found {
		if f.Category == CatSecret {
			claimed[f.Location.Line] = true
		}
	}
	var out []Finding
	for i, line := range strings.Split(text, "\n") {
		if claimed[i+1] {
			continue
		}
		out = append(out, scanEnvLine(line, loc(i+1))...)
	}
	return out
}

// envFileName reports whether a file is a dotenv file such as `.env`,
// `.env.local` or `dev.env`. Templates hold placeholders, not secrets.
func envFileName(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if filepath.Ext(base) != ".env" && !strings.HasPrefix(base, ".env") {
		return false
	}
	for _, t := range []string{".example", ".sample", ".template"} {
		if strings.Contains(base, t) {
			return false
		}
	}
	return true
}

// scannable reports whether a folder scan reads a file of this name at all.
func scannable(name string) bool {
	return textExt(filepath.Ext(name)) || envFileName(name) || filepath.Base(name) == ".npmrc"
}

// notShippedNote says how many files the walk read but that never reach a
// browser, so the report shows what it set aside and why.
func notShippedNote(counts map[PathClass]int) string {
	total := 0
	var parts []string
	for _, c := range []PathClass{ClassTest, ClassServer, ClassTooling, ClassGenerated, ClassVendored} {
		if n := counts[c]; n > 0 {
			total += n
			parts = append(parts, fmt.Sprintf("%d %s", n, c))
		}
	}
	if total == 0 {
		return ""
	}
	noun := "files"
	if total == 1 {
		noun = "file"
	}
	return fmt.Sprintf("%d %s not shipped: %s", total, noun, strings.Join(parts, ", "))
}

// serverFindings keeps what a file that never reaches a browser can still leak:
// a key in server code or in terminal tooling. Prompts, routes, logic, debug
// output and source maps only matter in code a browser receives.
func serverFindings(fs []Finding) []Finding {
	out := fs[:0]
	for _, f := range fs {
		switch f.Category {
		case CatPrompt, CatEndpoints, CatLogic, CatDebug, CatSourcemap:
			continue
		}
		out = append(out, f)
	}
	return out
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
	inlineBefore := inlineSuppressed.Load()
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
	rep.Coverage.Skipped = read.skipped
	rep.Coverage.Suppressed.IgnoreFile = read.ignoredFiles

	if opts.AI != nil || opts.Collect != nil {
		for _, src := range triagePlan(read.abs, rep.Findings) {
			extra, note, ran := triageText(ctx, opts, src.text, "", src.rel, rep.Findings)
			rep.Findings = append(rep.Findings, extra...)
			if note != "" {
				rep.Notes = append(rep.Notes, note)
			}
			rep.Coverage.AITriage = rep.Coverage.AITriage || ran
		}
	}

	rep.Coverage.Suppressed.Inline = int(inlineSuppressed.Load() - inlineBefore)
	finish(&rep, started)
	settleAutofix(read.abs, rep.Findings)
	return rep, nil
}
