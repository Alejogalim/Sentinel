package adversary

import (
	"context"
	"fmt"
	"strings"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// static bridges Dragnet's exposure rules into the report: the half of an attack
// that never touches the network, because the app already told everyone what it
// knows.
//
// A URL target still needs fetching, and Dragnet has its own client. A deep run
// reads the bundle through that same client, so it is asked for a rules-only
// scan and the fetched files are counted against this run's budget; a target
// that redirects off-origin is refused before the scan starts, because nothing
// here re-checks the destination.
func (s *sim) static(ctx context.Context) {
	var (
		rep dragnet.Report
		err error
	)
	switch {
	case strings.TrimSpace(s.target.Root) != "":
		rep, err = dragnet.ScanFolder(ctx, s.target.Root)
	case strings.TrimSpace(s.target.URL) != "":
		if s.base == nil {
			s.note("static: skipped, the target URL did not parse")
			return
		}
		// Dragnet reads pages, scripts and source maps with its own client. It
		// is handed this run's client, so every redirect is re-checked against
		// the scope and every fetch is counted against the budget: a target
		// that bounces to another host cannot make a loopback-only run fetch it.
		before := s.followRequests
		rep, err = dragnet.ScanURLWith(ctx, s.base.String(), dragnet.Options{HTTP: s.follow})
		if extra := s.followRequests - before; extra > 0 {
			s.note(fmt.Sprintf("static: %d fetch(es) counted against this run's budget", extra))
		}
	default:
		return
	}
	if err != nil {
		s.note("static: Dragnet could not read the target: " + err.Error())
		s.step("static", "Could not read the static surface", err.Error(), 0)
		return
	}

	seen := map[string]bool{}
	added := 0
	for _, f := range rep.Findings {
		cat, ok := bridgeCategory(f.Category)
		if !ok {
			continue
		}
		key := string(cat) + "\x00" + f.Evidence + "\x00" + f.Location.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		s.add(Finding{
			Severity:   severityOf(f.Severity),
			Category:   cat,
			Title:      bridgeTitle(f.Category),
			Evidence:   f.Evidence,
			Impact:     f.Why,
			Fix:        f.Fix,
			Location:   Location{URL: f.Location.URL, File: f.Location.File, Line: f.Location.Line},
			Confidence: "confirmed",
			Autofix:    f.Autofix && strings.TrimSpace(s.target.Root) != "",
			OriginID:   f.ID,
		})
		added++
	}

	where := s.target.Root
	if where == "" {
		where = s.target.URL
	} else if strings.TrimSpace(s.target.URL) != "" {
		// Both were given: the live attack read the deployed app, the static
		// pass read its source. Say so, because a fix lands in the source and
		// only reaches the live app after a rebuild.
		s.note("static: read the source folder; the deployed bundle at " + s.target.URL +
			" changes only after a rebuild and deploy")
	}
	s.step("static", "Read the shipped code and bundle",
		fmt.Sprintf("%d file(s), %d byte(s) read in %s; %d static finding(s)", rep.Files, rep.Bytes, where, added), added)
	for _, n := range rep.Notes {
		s.note("static: " + n)
	}
}

// bridgeCategory maps Dragnet's categories onto the report's.
func bridgeCategory(c dragnet.Category) (Category, bool) {
	switch c {
	case dragnet.CatSecret:
		return CatSecret, true
	case dragnet.CatLogic:
		return CatLogic, true
	case dragnet.CatSourcemap:
		return CatSourcemap, true
	case dragnet.CatEndpoints:
		return CatEndpoints, true
	case dragnet.CatPrompt:
		return CatPrompt, true
	case dragnet.CatDebug:
		return CatDebug, true
	}
	return "", false
}

// bridgeTitle is the sentence a finding row leads with.
func bridgeTitle(c dragnet.Category) string {
	switch c {
	case dragnet.CatSecret:
		return "Secret in the client bundle"
	case dragnet.CatLogic:
		return "Business logic shipped to the client"
	case dragnet.CatSourcemap:
		return "Source map is published"
	case dragnet.CatEndpoints:
		return "API map exposed"
	case dragnet.CatPrompt:
		return "Model prompt leaked"
	case dragnet.CatDebug:
		return "Debug artifact left in place"
	}
	return "Static exposure"
}

func severityOf(s dragnet.Severity) Severity {
	switch s {
	case dragnet.Critical:
		return Critical
	case dragnet.High:
		return High
	case dragnet.Medium:
		return Medium
	default:
		return Low
	}
}
