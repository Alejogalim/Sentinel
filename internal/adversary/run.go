package adversary

import (
	"context"
	"fmt"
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
		s.recon(ctx)
		s.surface(ctx)
		s.probe(ctx)
		if opts.Deep || opts.Intrusive {
			s.deep(ctx)
		}
		if opts.Intrusive {
			s.breach(ctx)
		}
	} else {
		s.step("recon", "Source-only target",
			"No URL was given, so there is no live surface to probe; the static agent reads the folder instead.", 0)
	}

	s.static(ctx)

	// Number before the judge: the rules-only summary and the model prompt both
	// cite finding ids, and an id assigned afterwards would be missing from both.
	number(s.findings)

	s.judge(ctx)

	// Empty, never nil: the contract's arrays are arrays, and the screen maps
	// over them without a guard.
	rep.Findings = append([]Finding{}, s.findings...)
	rep.Steps = append([]Step{}, s.steps...)
	rep.Notes = append([]string{}, s.notes...)
	rep.Score = score(s.findings)
	rep.Summary = s.summary
	rep.Model = s.model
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
