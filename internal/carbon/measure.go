package carbon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Measure builds an app on a throwaway copy and scores what a copier can read
// from the artifact it ships.
//
// The same commit is measured on both sides of a hardening change: ref "" is the
// working tree, any other ref is the commit it names. Nothing here is guessed:
// the build is the project's own, the ground truth is read from the plan's
// crown-jewel files, and every percentage is a found/total pair that Counts
// carries so the screen never shows a ratio without its n.
//
// A build that does not run is not an error for the app: the measurement says so
// (Built.Ran false, Exposure -1, Band "") and names the reason. Only a missing
// folder, or a copy that cannot be made, is an error.
//
// The ground truth is the plan's baseline (plan.Commit), never the tree under
// measure: a crown-jewel file deleted or moved after hardening keeps its
// fingerprint in the denominator, so moving the logic server-side lowers Logic
// instead of shrinking the total. A plan without a baseline commit uses the
// measured tree.
func Measure(ctx context.Context, app store.App, plan Plan, ref string, progress Progress) (Measurement, error) {
	report := func(step, detail string) {
		if progress != nil {
			progress(step, detail)
		}
	}
	root := strings.TrimSpace(app.Root)
	if root == "" {
		return Measurement{}, errors.New("carbon: measure needs the app folder")
	}
	if st, err := os.Stat(root); err != nil {
		return Measurement{}, fmt.Errorf("carbon: measure %s: %w", root, err)
	} else if !st.IsDir() {
		return Measurement{}, fmt.Errorf("carbon: measure %s: not a folder", root)
	}

	m := Measurement{AppID: app.ID, Created: time.Now().UTC()}
	where := "the working tree"
	if ref != "" {
		where = ref
	}
	report("build", "copying "+root+" ("+where+")")
	tree, err := Snapshot(ctx, root, ref)
	if err != nil {
		return Measurement{}, err
	}
	defer tree.Close()
	m.Commit, m.Dirty = tree.Commit, tree.Dirty

	report("build", "building the app in a throwaway copy")
	results := buildTree(ctx, tree, plan.Profile)
	m.Built = measureBuildInfo(results)

	truthSrc, err := measureBaselineTruth(ctx, app.ID, root, plan, tree.Dir, report)
	if err != nil {
		return Measurement{}, err
	}

	if !m.Built.Ran {
		// Nothing shipped, so there is nothing to score. The totals are still
		// filled in: they say what the measurement would have looked for.
		m.Counts = measureTruthCounts(truthSrc.resolve(nil))
		m.Exposure = -1 // explicitly not measured
		reason := m.Built.Reason
		if reason == "" {
			reason = "the build did not run"
		}
		report("measure", "nothing was built: "+reason)
		return m, nil
	}

	report("measure", "reading the artifact the build ships")
	artifact := measureReadArtifact(tree.Dir, results)
	truth := truthSrc.resolve(measureDependencyBaseline(artifact.files))
	m.Counts = measureTruthCounts(truth)

	m.Counts.LogicShipped = measureShippedLogic(truth, artifact.text)
	m.Counts.NamesFound = measureFound(truth.names, artifact.text)
	m.Counts.TextFound = measureFound(truth.strs, artifact.text)
	m.Components = Components{
		Logic: measurePercent(m.Counts.LogicShipped, m.Counts.LogicTotal),
		Names: measurePercent(m.Counts.NamesFound, m.Counts.NamesTotal),
		Text:  measurePercent(m.Counts.TextFound, m.Counts.TextTotal),
	}
	m.Leaks = measureLeaks(tree.Dir, results)
	m.Exposure, m.Band = ScoreExposure(m.Components, m.Leaks)

	report("measure", fmt.Sprintf("exposure %d of 100 (%s): %d files, %d bytes",
		m.Exposure, m.Band, m.Built.Files, m.Built.Bytes))
	return m, nil
}

// measureTruthCache keeps the source ground truth in memory per (app, baseline
// commit, crown-jewel set). Verify measures the same baseline on every run, and
// a git snapshot plus a source parse once is enough.
var (
	measureTruthMu    sync.Mutex
	measureTruthCache = map[string]gtSource{}
)

// measureTruthKey identifies one baseline ground truth: the app, the commit its
// plan was scanned from, and the crown-jewel files/names it cites.
func measureTruthKey(appID int64, commit string, jewels []CrownJewel) string {
	h := sha256.New()
	for _, jewel := range jewels {
		fmt.Fprintf(h, "%q\x00%q\x00%v\x00", jewel.File, jewel.Name, jewel.Client)
	}
	return fmt.Sprintf("%d\x00%s\x00%x", appID, commit, h.Sum(nil))
}

// measureBaselineTruth returns the ground truth a measurement scores against.
// When plan.Commit names a baseline, it is read from a snapshot of that commit,
// not from the tree being measured; the result is cached, so a verify does not
// snapshot the baseline again. A plan with no baseline commit uses the measured
// tree (treeDir), which is what a folder that is not a git repository has.
func measureBaselineTruth(ctx context.Context, appID int64, root string, plan Plan, treeDir string, report func(string, string)) (gtSource, error) {
	if plan.Commit == "" {
		return measureGroundTruthSource(treeDir, plan), nil
	}
	key := measureTruthKey(appID, plan.Commit, plan.CrownJewels)
	measureTruthMu.Lock()
	src, ok := measureTruthCache[key]
	measureTruthMu.Unlock()
	if ok {
		return src, nil
	}

	report("measure", "reading the ground truth at the baseline "+measureShortRef(plan.Commit))
	base, err := Snapshot(ctx, root, plan.Commit)
	if err != nil {
		return gtSource{}, fmt.Errorf("carbon: measure: ground truth at %s: %w", measureShortRef(plan.Commit), err)
	}
	src = measureGroundTruthSource(base.Dir, plan)
	base.Close()

	measureTruthMu.Lock()
	measureTruthCache[key] = src
	measureTruthMu.Unlock()
	return src, nil
}

// measureShortRef abbreviates a commit for a progress line.
func measureShortRef(commit string) string {
	commit = strings.TrimSpace(commit)
	if len(commit) > 8 {
		return commit[:8]
	}
	return commit
}

// measureTextExt are the output files Measure reads as text. A bundle, a style
// sheet, a page, a manifest and a source map are all readable by whoever gets
// them; images and fonts are counted in the size but not searched for logic.
var measureTextExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".html": true, ".htm": true,
	".json": true, ".map": true, ".txt": true, ".svg": true, ".webmanifest": true,
	".xml": true, ".wasm": true,
}

// measureArtifactFile is one file of the artifact, with its tree-relative name.
type measureArtifactFile struct {
	name string
	data []byte
}

// measureArtifact is what the artifact holds: every readable file, the same
// bytes concatenated for one search, and how much shipped.
type measureArtifact struct {
	files []measureArtifactFile
	text  []byte
}

// measureReadArtifact reads the shipped files of every build that ran: the
// output folders of a web build and the binaries of a Go build. A Go binary is
// read as bytes because that is what a copier has; its string table still holds
// the strings the code used.
func measureReadArtifact(treeDir string, results []buildResult) measureArtifact {
	var art measureArtifact
	for _, r := range results {
		out := r.out
		if !out.Ran {
			continue
		}
		switch out.Kind {
		case "web":
			if out.OutDir == "" {
				continue
			}
			_ = filepath.WalkDir(out.OutDir, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || !d.Type().IsRegular() {
					return nil
				}
				if !measureTextExt[strings.ToLower(path.Ext(p))] {
					return nil
				}
				data, err := os.ReadFile(p)
				if err != nil {
					return nil
				}
				art.files = append(art.files, measureArtifactFile{name: measureRel(treeDir, p), data: data})
				art.text = append(art.text, data...)
				art.text = append(art.text, '\n')
				return nil
			})
		case "go":
			if out.Binary == "" {
				continue
			}
			data, err := os.ReadFile(out.Binary)
			if err != nil {
				continue
			}
			art.files = append(art.files, measureArtifactFile{name: measureRel(treeDir, out.Binary), data: data})
			art.text = append(art.text, data...)
			art.text = append(art.text, '\n')
		}
	}
	return art
}

// measureRel is a slash path relative to the tree, for a file a leak names.
func measureRel(treeDir, file string) string {
	rel, err := filepath.Rel(treeDir, file)
	if err != nil {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(rel)
}

// measureBuildInfo joins what the builds reported into the one row a
// measurement stores. A partial build (the bundle failed, the binary built) is
// Ran with the failure named in Reason, never hidden.
func measureBuildInfo(results []buildResult) BuildInfo {
	var info BuildInfo
	var commands, reasons []string
	seenCommand := map[string]bool{}
	seenReason := map[string]bool{}
	for _, r := range results {
		out := r.out
		if out.Command != "" && !seenCommand[out.Command] {
			seenCommand[out.Command] = true
			commands = append(commands, out.Command)
		}
		if out.Ran {
			info.Ran = true
			info.Bytes += out.Bytes
			info.Files += out.Files
			info.Seconds += out.Seconds
			continue
		}
		if out.Reason == "" {
			continue
		}
		reason := measureBuildReason(out)
		if seenReason[reason] {
			continue
		}
		seenReason[reason] = true
		reasons = append(reasons, reason)
	}
	info.Command = strings.Join(commands, "; ")
	info.Reason = strings.Join(reasons, "\n")
	info.Seconds = buildRoundSeconds(info.Seconds)
	if len(results) == 0 {
		info.Reason = "no build command: the profile names no web or Go build"
	}
	return info
}

// measureBuildReason writes one build that did not run as a plain sentence a
// user can read. A compiler failure keeps the first three output lines; the
// rest of the log stays in the build row, not in the stored reason.
func measureBuildReason(out BuildOutput) string {
	kind := "web"
	if out.Kind == "go" {
		kind = "Go"
	}
	if strings.HasPrefix(out.Reason, "the app is part of the Go module") {
		return "The Go build was not measured: the app belongs to a Go module above the copied app folder."
	}
	if strings.HasPrefix(out.Reason, "build timed out") {
		return fmt.Sprintf("The %s build timed out on a copy of your app.", kind)
	}
	if strings.HasPrefix(out.Reason, "build failed:") {
		sentence := fmt.Sprintf("The %s build failed on a copy of your app.", kind)
		if lines := measureBuildErrorLines(out.Reason, 3); len(lines) > 0 {
			sentence += "\n" + strings.Join(lines, "\n")
		}
		return sentence
	}
	return out.Reason
}

// measureBuildErrorLines keeps the first n lines of a failed build's output,
// leaving out the command header and package-manager script banners. Tool
// colours are stripped: the sentence is read by a person, not a terminal.
func measureBuildErrorLines(reason string, n int) []string {
	var lines []string
	for _, line := range strings.Split(reason, "\n") {
		line = strings.TrimSpace(measureANSI.ReplaceAllString(line, ""))
		if line == "" || strings.HasPrefix(line, ">") {
			continue
		}
		if strings.HasPrefix(line, "build failed:") && !strings.Contains(strings.ToLower(line), "error") {
			continue
		}
		lines = append(lines, line)
		if len(lines) == n {
			break
		}
	}
	return lines
}

// measureANSI matches the colour escapes a build tool writes to a terminal.
var measureANSI = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// measureTruthCounts is the n behind every percentage.
func measureTruthCounts(truth gtTruth) Counts {
	return Counts{
		LogicTotal: len(truth.jewels),
		NamesTotal: len(truth.names),
		TextTotal:  len(truth.strs),
	}
}

// measureFound counts how many tokens appear in the artifact text.
func measureFound(tokens []string, text []byte) int {
	found := 0
	for _, tok := range tokens {
		if bytes.Contains(text, []byte(tok)) {
			found++
		}
	}
	return found
}

// measureShippedLogic counts the client crown jewels whose body is recognisable
// in the artifact. Three body tokens are enough; when a body has fewer than
// three, all of them have to be there. A jewel without any token falls back to
// its name.
func measureShippedLogic(truth gtTruth, text []byte) int {
	shipped := 0
	for _, jewel := range truth.jewels {
		need := len(jewel.tokens)
		if need > 3 {
			need = 3
		}
		if need == 0 {
			if jewel.name != "" && bytes.Contains(text, []byte(jewel.name)) {
				shipped++
			}
			continue
		}
		found := 0
		for _, tok := range jewel.tokens {
			if bytes.Contains(text, []byte(tok)) {
				found++
			}
		}
		if found >= need {
			shipped++
		}
	}
	return shipped
}

// measurePercent is found/total rounded to a whole percent; 0 when there is
// nothing to look for, which Counts says out loud.
func measurePercent(found, total int) int {
	if total <= 0 {
		return 0
	}
	pct := int(math.Round(float64(found) * 100 / float64(total)))
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

// measureLeaks is the blueprint list: what the artifact hands over beyond the
// logic numbers.
//
//   - a source map in a web output is the original source with names and
//     comments, so it is always a leak;
//   - a secret Dragnet's rules confirm in the output is a leak;
//   - a .env file that ended up in the output is a debug artifact.
//
// Findings come from the same output scan Dragnet already runs for verification,
// never from a second, weaker scanner.
func measureLeaks(treeDir string, results []buildResult) []Leak {
	var leaks []Leak
	seen := map[string]bool{}
	add := func(kind, file, detail string) {
		key := kind + "\x00" + file
		if file == "" || seen[key] {
			return
		}
		seen[key] = true
		leaks = append(leaks, Leak{Kind: kind, File: file, Detail: detail})
	}

	for _, r := range results {
		out := r.out
		if !out.Ran || out.Kind != "web" || out.OutDir == "" {
			continue
		}
		_ = filepath.WalkDir(out.OutDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			name := measureRel(treeDir, p)
			base := path.Base(name)
			switch {
			case strings.EqualFold(path.Ext(name), ".map"):
				add(LeakSourcemap, name, "the source map ships the original source, names and comments")
			case base == ".env" || strings.HasPrefix(base, ".env."):
				add(LeakDebug, name, "an environment file ships with the build")
			}
			return nil
		})
		for _, finding := range r.findings {
			if finding.Category != dragnet.CatSecret {
				continue
			}
			file := path.Join(out.Dir, filepath.ToSlash(finding.Location.File))
			if file == "" {
				file = "(build output)"
			}
			detail := strings.TrimSpace(finding.Evidence)
			if detail == "" {
				detail = finding.Why
			}
			if finding.Rule != "" {
				detail = finding.Rule + ": " + detail
			}
			add(LeakSecret, file, detail)
		}
	}

	sort.Slice(leaks, func(i, j int) bool {
		if leaks[i].Kind != leaks[j].Kind {
			return leaks[i].Kind < leaks[j].Kind
		}
		return leaks[i].File < leaks[j].File
	})
	return leaks
}

// ScoreExposure turns the components into the headline: 40% logic, 30% names,
// 30% text, rounded to the nearest 5. A blueprint leak floors it at 60, because
// a public source map or a shipped secret is a High finding whatever else the
// numbers say.
func ScoreExposure(c Components, leaks []Leak) (exposure int, band string) {
	score := 0.4*float64(c.Logic) + 0.3*float64(c.Names) + 0.3*float64(c.Text)
	exposure = int(math.Round(score/5)) * 5
	if exposure < 0 {
		exposure = 0
	}
	if exposure > 100 {
		exposure = 100
	}
	if len(leaks) > 0 && exposure < 60 {
		exposure = 60
	}
	return exposure, measureBand(exposure)
}

// measureBand maps an exposure to the band the screen shows.
func measureBand(exposure int) string {
	switch {
	case exposure < 25:
		return BandLow
	case exposure < 60:
		return BandModerate
	case exposure < 85:
		return BandHigh
	default:
		return BandVeryHigh
	}
}
