package protect

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/maze"
)

// ErrApplied reports that there is nothing left to write: the patch for this
// item, built from the tree as it is now, would change no bytes.
var ErrApplied = errors.New("protect: this protection is already applied")

// ErrNotApplicable reports that this app has nothing for the item to work on: a
// URL-only app has no folder, a desktop app has no web root, a folder app with no
// Go mux and no Express app has nowhere to put the trap.
var ErrNotApplicable = errors.New("protect: this protection does not apply to this app")

// ErrAgentOnly reports that this stack has no generator here, so the item is a
// specification the user's own coding agent can implement. It is not a failure:
// the plan says so, and the handoff prompt carries the spec.
var ErrAgentOnly = errors.New("protect: no generator for this stack; the plan hands the spec to an agent")

// The marker lines that make Sentinel's own robots.txt block findable inside a
// file the user also edits.
const (
	robotsBegin = "# BEGIN sentinel"
	robotsEnd   = "# END sentinel"
)

// honestEdits builds the M-honest patch: every honest file into the detected web
// root, robots.txt merged around Sentinel's block instead of replaced, and
// nothing written anywhere the user's own file lives.
//
// The rule from the contract is enforced here rather than by the caller: a file
// that exists without Sentinel's footer is the user's, so it is skipped and
// reported, not patched.
func honestEdits(app App, s Settings, p Profile) ([]dragnet.Edit, []string, error) {
	if app.Root == "" {
		return nil, nil, ErrNotApplicable
	}
	if p.WebRoot == "" {
		return nil, nil, ErrNotApplicable
	}
	if p.Desktop != "" {
		return nil, nil, ErrNotApplicable
	}
	files := maze.HonestFilesForApp(maze.HonestOptions{
		App:          app.Name,
		License:      settingsLicense(s),
		Contact:      settingsContact(s),
		CanonicalURL: settingsCanonical(s, app),
		TrapPrefix:   s.TrapPrefix,
		// AGENTS.md at the repo root is instructions for the owner's own coding
		// agent, not a public file. Hard rule 2.
		SkipAgentsMD: p.WebRoot == ".",
	})

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var (
		edits   []dragnet.Edit
		skipped []string
	)
	for _, name := range names {
		rel := name
		if p.WebRoot != "." {
			rel = path.Join(p.WebRoot, name)
		}
		full := filepath.Join(app.Root, filepath.FromSlash(rel))
		body, err := os.ReadFile(full)
		switch {
		case errors.Is(err, os.ErrNotExist):
			after := files[name]
			if name == "robots.txt" {
				// A new robots.txt is written in the merged form too, so the
				// first apply is also the last one: the block's markers are how
				// the next run finds its own text.
				after, _ = mergeRobots("", files[name])
			}
			edits = append(edits, dragnet.Edit{Path: rel, After: after, Create: true})
		case err != nil:
			// Unreadable is not ours to overwrite either.
			skipped = append(skipped, rel)
		case name == "robots.txt":
			after, changed := mergeRobots(string(body), files[name])
			if !changed {
				continue
			}
			edits = append(edits, dragnet.Edit{Path: rel, Before: string(body), After: after})
		default:
			current := string(body)
			if current == files[name] {
				continue // already exactly what we would write
			}
			if !hasFooter(current) {
				skipped = append(skipped, rel) // theirs
				continue
			}
			edits = append(edits, dragnet.Edit{Path: rel, Before: current, After: files[name]})
		}
	}
	if len(edits) == 0 {
		if len(skipped) > 0 {
			return nil, skipped, ErrApplied
		}
		return nil, nil, ErrApplied
	}
	return edits, skipped, nil
}

// mergeRobots appends or replaces Sentinel's block in an existing robots.txt and
// reports whether anything moved. A file without a block gets one appended: the
// user's own directives, whatever they are, stay exactly where they were.
func mergeRobots(existing, generated string) (string, bool) {
	block := robotsBlock(generated)
	if block == "" {
		return existing, false
	}
	start := strings.Index(existing, robotsBegin)
	end := strings.Index(existing, robotsEnd)
	switch {
	case start >= 0 && end > start:
		end += len(robotsEnd)
		// Swallow the newline that follows the end marker, if any.
		if end < len(existing) && existing[end] == '\n' {
			end++
		}
		merged := existing[:start] + block + existing[end:]
		return merged, merged != existing
	case start >= 0 || end >= 0:
		// One marker without the other: a half-removed block. Treat the file as
		// the user's and stay out of it rather than guess where their text ends.
		return existing, false
	}
	out := existing
	if out != "" && !strings.HasSuffix(out, "\n") {
		// The user's last line has no newline: give the block a line of its own
		// without touching theirs.
		out += "\n"
	}
	out += block
	return out, out != existing
}

// robotsBlock lifts Sentinel's marked block out of a generated robots.txt. The
// generated file's own header and AI groups are the block: this is the whole file
// Sentinel owns, and nothing else in the user's robots.txt is touched.
func robotsBlock(generated string) string {
	generated = strings.TrimRight(generated, "\n")
	if generated == "" {
		return ""
	}
	return robotsBegin + "\n" + generated + "\n" + robotsEnd + "\n"
}

// hasFooter reports whether body carries Sentinel's visible footer line, which is
// how a later run tells its own file from the user's.
func hasFooter(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		if strings.HasPrefix(line, "Generated by Sentinel for ") {
			return true
		}
	}
	return false
}
