package adversary

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Run performs one attack simulation. It never writes to the target: every
// request is a GET, HEAD, OPTIONS or TRACE, and the only side effect is a log
// line on the target's own server.
//
// A run with no URL still works: the static agent reads the folder, so a
// desktop app or an unreleased build can be reviewed before it is deployed.
func Run(ctx context.Context, t Target, opts Options) (Report, error) {
	// Normalize before anything reads the target: CheckURL accepts a bare
	// host:port and adds the scheme, and the simulation has to see that same
	// string or its base URL is nil.
	if strings.TrimSpace(t.URL) != "" {
		u, err := CheckURL(ctx, t.URL, opts.AllowRemote)
		if err != nil {
			return Report{}, err
		}
		t.URL = u.String()
	}
	if err := CheckTarget(ctx, t, opts.AllowRemote); err != nil {
		return Report{}, err
	}

	s := newSim(t, opts)
	rep := Report{
		Target:   targetLabel(t),
		Kind:     runKind(t),
		Started:  time.Now().UTC(),
		Mode:     "standard",
		Steps:    []Step{},
		Findings: []Finding{},
	}
	if opts.Deep {
		rep.Mode = "deep"
	}
	if opts.Intrusive {
		rep.Mode = "intrusive"
	}

	if strings.TrimSpace(t.URL) != "" {
		// Recon and the browser are discovery, not hypotheses: they decide what
		// the queue can test, so they run before it opens.
		s.recon(ctx)
		if opts.Browser {
			s.browser(ctx)
		}

		if opts.Deep || opts.Intrusive {
			s.depth = 1
		}
		if opts.Intrusive {
			s.depth = 2
		}

		if opts.Intrusive {
			s.breach(ctx)
		}

		// Everything else is dispatched from the queue: priority order, one owner
		// per lead, and every lead closes.
		s.queueRun(ctx, nil)
	} else {
		s.step("recon", "Source-only target",
			"No URL was given, so there is no live surface to probe; the static agent reads the folder instead.", 0)
	}

	// The static stage reads the folder, which every mode does: a deep run's
	// stage depth must not follow it there, or a standard rescan could never
	// retire a source finding.
	s.depth = 0
	s.static(ctx)

	// The route inventory reads the app's own router. It is what lets a folder
	// target be attacked as thoroughly as a URL target: the crawl cannot see a
	// route behind a role check, and the source names it.
	if facts := s.routeInventory(ctx); len(facts) > 0 {
		s.inventory = facts
		s.step("inventory", "Read the app's router", routeInventorySummary(facts), len(facts))
		for f := range facts {
			fact := facts[f]
			s.coverage = append(s.coverage, CoverageItem{
				Kind: "route", State: "declared",
				Detail: fact.Method + " " + fact.Path,
			})
		}
	}

	// Collapse repeats before numbering and before the plan: the summary must
	// count the rows the screen shows, not the probes that fired.
	s.findings = dedupe(s.findings)

	// Number before the judge: the rules-only summary and the model prompt both
	// cite finding ids, and an id assigned afterwards would be missing from both.
	number(s.findings)

	// After dedupe and numbering: the fingerprint identity is the deduped row,
	// so a folded repeat does not become a second identity that then looks
	// fixed on the next run.
	AssignFingerprints(s.findings)

	// Evidence collected before the fingerprints existed is attached now, so the
	// Verifier has something to replay for every finding that claimed a
	// differential.
	bySeq := make(map[int]*Finding, len(s.findings))
	for i := range s.findings {
		bySeq[s.findings[i].Seq] = &s.findings[i]
	}
	for _, pe := range s.pendingEvidence {
		f, ok := bySeq[pe.seq]
		if !ok || f.Fingerprint == "" {
			continue
		}
		if _, taken := s.evidence[f.Fingerprint]; taken {
			continue
		}
		s.evidence[f.Fingerprint] = pe.ev
	}

	// The Verifier replays what the team proved, then the tiers are final.
	s.verifyResults = s.verify(ctx)

	// Attach the proof to the finding it belongs to, after the tiers are final so
	// the panel shows the verdict the row carries.
	for i := range s.findings {
		if ev, ok := s.evidence[s.findings[i].Fingerprint]; ok {
			evCopy := ev
			s.findings[i].Proof = &evCopy
		}
	}

	s.judge(ctx)

	// Empty, never nil: the contract's arrays are arrays, and the screen maps
	// over them without a guard.
	rep.Findings = s.findings
	rep.Steps = append([]Step{}, s.steps...)
	rep.Notes = append([]string{}, s.notes...)
	rep.Score = score(s.findings)
	rep.Leads = s.leadRows
	if len(s.inventory) > 0 {
		rep.Routes = inventoryAsJSON(s.inventory)
		rep.RouteCount = len(s.inventory)
	}
	for _, c := range s.coverage {
		rep.Coverage = append(rep.Coverage, CoverageRow{Kind: c.Kind, State: c.State, Detail: c.Detail})
	}
	if s.ledger != nil {
		rows, _ := s.ledger.Report()
		for _, lr := range rows {
			rep.Ledger = append(rep.Ledger, LedgerRow{Operator: lr.Operator, Spent: lr.Spent, Cap: lr.Cap, Share: lr.Share})
		}
	}
	rep.Summary = s.summary
	rep.Plan = fixPlanJSON(s.fixPlan)
	rep.Team = buildTelemetry(s.leadRows, rep.Ledger)
	rep.Roster = append([]TeamMember{}, Team...)
	rep.Model = s.model
	rep.Session = opts.Auth.Describe()
	rep.SessionRejected = s.sessionRejected
	rep.Requests = s.requests
	rep.Finished = time.Now().UTC()
	rep.Duration = rep.Finished.Sub(rep.Started)

	if ctx.Err() != nil {
		rep.Notes = append(rep.Notes, "run stopped early: "+ctx.Err().Error())
	}
	s.step("done", "Simulation complete",
		fmt.Sprintf("%d request(s) in %s; score %d/100 across %d finding(s)",
			rep.Requests, rep.Duration.Round(time.Millisecond), rep.Score, len(rep.Findings)),
		len(rep.Findings))
	rep.Steps = append([]Step{}, s.steps...)
	return rep, nil
}

// moreLikeRe finds the count suffix a previous fold added.
var moreLikeRe = regexp.MustCompile(`\s*\(and \d+ more like it\)$`)

// locKey is a location as one comparable string.
func locKey(l Location) string {
	return l.URL + "\x00" + l.File + "\x00" + itoa(l.Line)
}

// dedupe collapses the same weakness proved twice. A page with two forms that
// share a problem is one finding with a count, not two rows; an exact repeat
// (same category, title and location) is dropped outright.
func dedupe(fs []Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	seenExact := map[string]bool{}
	byTitle := map[string]int{} // category|title -> index in out
	counts := map[string]int{}
	for _, f := range fs {
		exact := string(f.Category) + "\x00" + f.Title + "\x00" + locKey(f.Location) + "\x00" + f.Location.Param
		if seenExact[exact] {
			continue
		}
		seenExact[exact] = true

		key := string(f.Category) + "\x00" + f.Title
		if f.Autofix {
			// A patch is per file: two debug leftovers in two files are two
			// fixes, and folding them would drop one before the fixer sees it.
			// An advisory finding has no patch to lose, so it folds by title.
			key += "\x00" + locKey(f.Location)
		}
		if i, ok := byTitle[key]; ok {
			counts[key]++
			// The first row keeps the first location; the count is appended
			// once at the end so the evidence sentence stays readable.
			out[i].Evidence = strings.TrimSuffix(out[i].Evidence, moreLikeRe.FindString(out[i].Evidence))
			out[i].Evidence += fmt.Sprintf(" (and %d more like it)", counts[key]-1)
			continue
		}
		byTitle[key] = len(out)
		counts[key] = 1
		out = append(out, f)
	}
	return out
}

// runKind names what the run actually looked at, which can be both sides of a
// web app: the live server and the folder that builds it.
func runKind(t Target) string {
	url := strings.TrimSpace(t.URL) != ""
	root := strings.TrimSpace(t.Root) != ""
	switch {
	case url && root:
		return "url+folder"
	case url:
		return "url"
	default:
		return "folder"
	}
}

// targetLabel is the one line the UI and the stored run name the target by.
func targetLabel(t Target) string {
	if strings.TrimSpace(t.URL) != "" {
		return strings.TrimSpace(t.URL)
	}
	return strings.TrimSpace(t.Root)
}
