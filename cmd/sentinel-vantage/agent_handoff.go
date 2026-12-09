package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
	"github.com/Alejogalim/sentinel/internal/handoff"
	"github.com/Alejogalim/sentinel/internal/protect"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// launchSections is the order every launcher answer and the pending list use:
// Perimeter first (everything else is safer behind it), then the sections that
// change code, then the build. Lineup cases are not in it: a case has its own
// folder and tools and launches from the case view on its own.
var launchSections = []string{"perimeter", "dragnet", "carbon", "tripwire", "maze", "build"}

// registerAgentRoutes serves Fix with agent: which coding agents and terminals
// exist, one launch for any section of Sentinel's plan, and the list of what is
// still pending for an app.
func registerAgentRoutes(mux *http.ServeMux, st *store.Store, bridge *perimeterBridge) {
	mux.HandleFunc("GET /api/agents", func(w http.ResponseWriter, r *http.Request) {
		name, ok := handoff.FindTerminal()
		writeJSON(w, http.StatusOK, map[string]any{
			"terminal": map[string]any{"found": ok, "name": name},
			"agents":   handoff.Agents(),
		})
	})

	mux.HandleFunc("POST /api/agent/launch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID   int64    `json:"appId"`
			Items   []string `json:"items"`
			Analyze bool     `json:"analyze"`
			Agent   string   `json:"agent"`
			Model   string   `json:"model"`
			DryRun  bool     `json:"dryRun"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		items := dedupStrings(body.Items)
		if (len(items) > 0) == body.Analyze {
			writeError(w, http.StatusBadRequest, errors.New("choose items or analyze"))
			return
		}
		if !handoff.KnownAgent(body.Agent) {
			writeError(w, http.StatusBadRequest, errors.New("unknown agent"))
			return
		}
		if !handoff.ValidModel(body.Model) {
			writeError(w, http.StatusBadRequest, errors.New("invalid model name"))
			return
		}
		// A Lineup case has its own folder and its own read-only tools, so it is
		// launched on its own rather than stapled to another section's session.
		// It needs no app folder: the case folder is where the agent works.
		if caseID, ok, err := lineupCaseItem(items); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		} else if ok {
			launchLineupCase(w, r, st, caseID, body.Agent, body.Model, body.DryRun)
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		folder, ok := launchFolder(w, app)
		if !ok {
			return
		}
		if body.Analyze {
			writeAnalysisHandoff(w, app, folder, body.Agent, body.Model, body.DryRun)
			return
		}

		// Route every id by its prefix, then group the work into sections. An id
		// with no known prefix is the caller's typo and names itself in a 400; a
		// known id that is not in its section's plan is a 404 with the fact.
		bySection := map[string][]string{}
		for _, id := range items {
			section, ok := launchSectionOf(id)
			if !ok {
				writeError(w, http.StatusBadRequest, fmt.Errorf("unknown item %s", id))
				return
			}
			bySection[section] = append(bySection[section], id)
		}
		var present []string
		for _, section := range launchSections {
			if len(bySection[section]) > 0 {
				present = append(present, section)
			}
		}

		prompts := make(map[string]string, len(present))
		combined := len(present) > 1
		count := 0
		for _, section := range present {
			prompt, n, err := sectionHandoffPrompt(r.Context(), st, bridge, app, folder, section, bySection[section], combined)
			if err != nil {
				if writeRefusal(w, err) {
					return
				}
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			prompts[section] = prompt
			count += n
		}

		prompt := prompts[present[0]]
		if combined {
			parts := make([]handoff.CombinedPart, 0, len(present))
			for _, section := range present {
				parts = append(parts, handoff.CombinedPart{
					Section: section,
					Title:   sectionPartTitle(section),
					Brief:   prompts[section],
					Verify:  sectionVerify(section, app.ID),
				})
			}
			prompt = handoff.BuildCombinedPrompt(handoff.CombinedInput{
				AppID: app.ID, AppName: app.Name, Folder: folder, Parts: parts, Started: time.Now(),
			})
		}
		answerLaunchHandoff(w, body.Agent, body.Model, folder, prompt, body.DryRun, count, present, false)
	})

	mux.HandleFunc("GET /api/agent/pending", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("appId")), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("appId must be an app id"))
			return
		}
		app, err := st.GetApp(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		items, err := pendingItems(r.Context(), st, bridge, app)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	})
}

// launchFolder resolves the app's source folder to the absolute directory the
// agent is started in. Every section writes in the folder, so no launch is
// offered without one.
func launchFolder(w http.ResponseWriter, app store.App) (string, bool) {
	folder := strings.TrimSpace(app.Root)
	if folder == "" {
		writeError(w, http.StatusConflict, errors.New("this app has no source folder to open an agent in"))
		return "", false
	}
	abs, err := filepath.Abs(folder)
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return "", false
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		writeError(w, http.StatusConflict, errors.New("this app's source folder is not an existing directory"))
		return "", false
	}
	return abs, true
}

// launchSectionOf maps an item id to the section that owns it. The ids are the
// stable ones Sentinel already uses in its plans and its MCP tools.
func launchSectionOf(id string) (string, bool) {
	switch {
	case strings.HasPrefix(id, "D-"):
		return "dragnet", true
	case strings.HasPrefix(id, "C-"):
		return "carbon", true
	case strings.HasPrefix(id, "L-"):
		return "lineup", true
	case id == protect.ItemCanaries:
		return "tripwire", true
	case id == protect.ItemHonest, id == protect.ItemTrap:
		return "maze", true
	case id == itemPerimeter:
		return "perimeter", true
	case id == itemHardenBuild:
		return "build", true
	}
	return "", false
}

// sectionHandoffPrompt builds the report for one section. A single section keeps
// that section's own prompt; in a combined hand-off (embedded) the section body
// leaves the header, the branch and the commits to the combined prompt.
func sectionHandoffPrompt(ctx context.Context, st *store.Store, bridge *perimeterBridge, app store.App, folder, section string, ids []string, embedded bool) (string, int, error) {
	switch section {
	case "dragnet":
		return findingHandoffPrompt(ctx, st, app, folder, ids, embedded)
	case "carbon":
		return hardeningHandoffPrompt(ctx, st, app, folder, ids, embedded)
	case "tripwire", "maze":
		return protectionHandoffPrompt(ctx, st, app, folder, ids, embedded)
	case "perimeter":
		return perimeterHandoffPrompt(ctx, st, bridge, app, folder, embedded)
	case "build":
		return buildHandoffPrompt(app, folder, embedded)
	}
	return "", 0, fmt.Errorf("unknown section %q", section)
}

// findingHandoffPrompt is the Dragnet half: the stored findings the caller named,
// one report, worst first when there are several. A single finding keeps the
// one-finding report; several are capped so the agent's context stays usable.
func findingHandoffPrompt(ctx context.Context, st *store.Store, app store.App, folder string, ids []string, embedded bool) (string, int, error) {
	findings, err := storedFindings(ctx, st, app.ID)
	if err != nil {
		return "", 0, err
	}
	covered := make([]dragnet.Finding, 0, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(findings, func(f dragnet.Finding) bool { return fixplan.DragnetItemID(f) == id })
		if i < 0 {
			return "", 0, refuse(http.StatusNotFound, "finding %s is not in this app's Dragnet report", id)
		}
		covered = append(covered, findings[i])
	}
	if len(covered) == 1 {
		prompt := handoff.BuildPrompt(handoff.PromptInput{AppID: app.ID, AppName: app.Name, Folder: folder, Finding: covered[0], Embedded: embedded})
		return prompt, 1, nil
	}
	var omitted int
	covered, omitted = handoff.CapBatch(covered)
	prompt := handoff.BuildBatchPrompt(handoff.BatchPromptInput{
		AppID: app.ID, AppName: app.Name, Folder: folder, Findings: covered, Omitted: omitted, Started: time.Now(), Embedded: embedded,
	})
	return prompt, len(covered), nil
}

// protectionHandoffPrompt is Fortify's half: the plan's protections the caller
// named. T-canaries carries the exact marks, so the values are resolved (and the
// first plant invents them) before the plan is built, exactly as Fortify does.
func protectionHandoffPrompt(ctx context.Context, st *store.Store, app store.App, folder string, ids []string, embedded bool) (string, int, error) {
	wantCanaries := slices.Contains(ids, protect.ItemCanaries)
	if wantCanaries {
		cans, err := tripwire.List(ctx, st, app.ID)
		if err != nil {
			return "", 0, err
		}
		if len(cans) == 0 {
			if _, err := tripwire.Ensure(ctx, st, app, 3); err != nil {
				return "", 0, err
			}
		}
	}
	// The trap spec embeds the install's public key, and a preview is a step
	// toward implementing it, so the key is created here.
	fs, err := fortifyStateOf(ctx, st, app, fortifyOpts{CreateKey: true})
	if err != nil {
		return "", 0, err
	}
	covered := make([]protect.Item, 0, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(fs.Plan.Items, func(it protect.Item) bool { return it.ID == id })
		if i < 0 {
			return "", 0, refuse(http.StatusNotFound, "protection %s is not in this app's Fortify plan", id)
		}
		covered = append(covered, fs.Plan.Items[i])
	}
	// The marks are printed verbatim, and only for the section that asked for
	// them: a maze-only prompt says nothing about Tripwire's values.
	var briefs []handoff.CanaryBrief
	if wantCanaries {
		for _, c := range fs.Cans {
			briefs = append(briefs, handoff.CanaryBrief{
				Value: c.Value, Kind: c.Kind, Placement: c.Placement, Status: c.Status, Body: c.Body,
			})
		}
	}
	prompt := handoff.BuildProtectionPrompt(handoff.ProtectionInput{
		AppID: app.ID, AppName: app.Name, Folder: folder,
		Profile: fs.Plan.Profile, Items: covered, Trap: fs.Plan.Trap, Settings: fs.Settings,
		Canaries: briefs, PublicKey: fs.public(), Embedded: embedded,
	})
	return prompt, len(covered), nil
}

// hardeningHandoffPrompt is Carbon's half: the stored plan's items the caller
// named. No plan is a 409: the prompt would describe nothing.
func hardeningHandoffPrompt(ctx context.Context, st *store.Store, app store.App, folder string, ids []string, embedded bool) (string, int, error) {
	plan, ok, err := carbon.LoadPlan(ctx, st, app.ID)
	if err != nil {
		return "", 0, err
	}
	if !ok {
		return "", 0, refuse(http.StatusConflict, "this app has no hardening plan yet: scan it in Carbon first")
	}
	covered := make([]carbon.Item, 0, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(plan.Items, func(it carbon.Item) bool { return it.ID == id })
		if i < 0 {
			return "", 0, refuse(http.StatusNotFound, "hardening item %s is not in this app's plan", id)
		}
		covered = append(covered, plan.Items[i])
	}
	prompt := handoff.BuildHardeningPrompt(handoff.HardeningInput{
		AppID: app.ID, AppName: app.Name, Folder: folder, Plan: plan, Items: covered, Embedded: embedded,
	})
	return prompt, len(covered), nil
}

// perimeterHandoffPrompt is Perimeter's half: the gateway that fronts the app.
// Upstream is the address the app runs at, and the public address comes from the
// saved Perimeter target when there is one, the same pair the setup card uses.
func perimeterHandoffPrompt(ctx context.Context, st *store.Store, bridge *perimeterBridge, app store.App, folder string, embedded bool) (string, int, error) {
	upstream := strings.TrimSpace(app.URL)
	public := ""
	if target, ok := launchPerimeterTarget(ctx, st, bridge, app); ok {
		public = strings.TrimSpace(target.PublicURL)
	}
	// A gateway that answered already knows the two addresses; its cached status
	// is the same source the overview reads.
	if bridge != nil {
		if status, ok := bridge.cachedStatus(app.ID); ok {
			if v := strings.TrimSpace(status.Upstream); v != "" {
				upstream = v
			}
			if public == "" && !isLoopbackURL(status.PublicURL) {
				public = strings.TrimSpace(status.PublicURL)
			}
		}
	}
	prompt := handoff.BuildPerimeterPrompt(handoff.PerimeterPromptInput{
		AppID: app.ID, AppName: app.Name, Folder: folder,
		Upstream: upstream, PublicURL: public, Embedded: embedded,
	})
	return prompt, 1, nil
}

// launchPerimeterTarget resolves the gateway in front of an app the way the
// Perimeter screen does: the newest saved remote target, else the implicit local
// gateway when it fronts this app by name.
func launchPerimeterTarget(ctx context.Context, st *store.Store, bridge *perimeterBridge, app store.App) (store.PerimeterTarget, bool) {
	if t, ok, err := st.PerimeterTargetForApp(ctx, app.ID); err == nil && ok && strings.TrimSpace(t.AdminURL) != "" {
		return t, true
	}
	if bridge != nil {
		if ep, ok := bridge.localTarget(); ok && ep.AppID == app.ID {
			return ep, true
		}
	}
	return store.PerimeterTarget{}, false
}

// buildHandoffPrompt is H-build: the Vite config at the root, hardened. Nothing
// left to harden (or no Vite config) is a 404, not a prompt about nothing.
func buildHandoffPrompt(app store.App, folder string, embedded bool) (string, int, error) {
	fx, err := dragnet.HardenBuild(folder)
	if dragnet.IsNoFix(err) {
		return "", 0, refuse(http.StatusNotFound, "the production build is already hardened, or the folder has no Vite config at its root")
	}
	if err != nil {
		return "", 0, err
	}
	item := protect.Item{
		ID: itemHardenBuild, Title: fx.Title,
		Why:    "A production build that ships source maps, console output and debugger calls gives a copier the code and the names it would otherwise have to guess.",
		Status: protect.StatusMissing, Detail: "the production build still carries debug output or source maps",
		Files: fx.Files, Autofix: true,
	}
	prompt := handoff.BuildProtectionPrompt(handoff.ProtectionInput{
		AppID: app.ID, AppName: app.Name, Folder: folder,
		Profile: protect.Detect(folder), Items: []protect.Item{item}, Embedded: embedded,
	})
	return prompt, 1, nil
}

// writeAnalysisHandoff answers analyze: the whole app's analysis brief, which
// asks the user's own agent to read the project and submit the hardening plan
// through the Sentinel MCP tool. The prompt is the deliverable, so dryRun is how
// the screen shows it without opening a terminal. The session is read-only: the
// MCP server is attached with no --write root.
func writeAnalysisHandoff(w http.ResponseWriter, app store.App, folder, agent, model string, dryRun bool) {
	p := carbon.Detect(folder)
	prompt := handoff.BuildAnalysisPrompt(handoff.AnalysisInput{
		AppID:       app.ID,
		AppName:     app.Name,
		Folder:      folder,
		Profile:     p,
		CrownJewels: carbon.FindCrownJewels(folder, p),
		Catalog:     carbon.Catalog(),
		Theater:     carbon.Theater(),
	})
	answerLaunchHandoff(w, agent, model, folder, prompt, dryRun, 0, []string{"carbon"}, true)
}

// answerLaunchHandoff answers a built report: dryRun returns it, otherwise the
// agent's terminal is opened in the folder. count is omitted when zero (an
// analysis covers the app, not a list of items).
func answerLaunchHandoff(w http.ResponseWriter, agent, model, folder, prompt string, dryRun bool, count int, sections []string, readOnly bool) {
	if dryRun {
		out := map[string]any{
			"launched": false, "agent": agent, "model": model, "prompt": prompt, "sections": sections,
		}
		if count > 0 {
			out["count"] = count
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	res, err := handoff.Launch(handoff.LaunchOptions{Agent: agent, Model: model, Folder: folder, Prompt: prompt, ReadOnly: readOnly})
	switch {
	case errors.Is(err, handoff.ErrUnknownAgent), errors.Is(err, handoff.ErrBadModel):
		writeError(w, http.StatusBadRequest, err)
	case errors.Is(err, handoff.ErrBadFolder), errors.Is(err, handoff.ErrNotInstalled), errors.Is(err, handoff.ErrNoTerminal):
		writeError(w, http.StatusConflict, err)
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
	default:
		out := map[string]any{
			"launched": true, "agent": res.Agent, "model": res.Model, "dir": res.Folder,
			"terminal": res.Terminal, "sections": sections,
		}
		if count > 0 {
			out["count"] = count
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// sectionPartTitle is the heading a combined hand-off gives one section.
func sectionPartTitle(section string) string {
	switch section {
	case "perimeter":
		return "Perimeter — put the gateway in front"
	case "dragnet":
		return "Dragnet — fix what a copier can read"
	case "carbon":
		return "Carbon — harden the app"
	case "tripwire":
		return "Tripwire — plant the marks"
	case "maze":
		return "Maze — what agents read and the traps"
	case "build":
		return "Build — harden the production build"
	}
	return section
}

// sectionVerify is how a combined hand-off proves one section.
func sectionVerify(section string, appID int64) string {
	switch section {
	case "dragnet":
		return fmt.Sprintf("call `verify_fix` with appId %d and each finding's item id; report `closed`, `still_open` or `needs_human` per finding, and use `dismiss_finding` only for a real false positive.", appID)
	case "carbon":
		return fmt.Sprintf("call `verify_fix` with appId %d and each hardening item id; `closed` means the change is measured and in place, `still_open` means it is not there yet.", appID)
	case "tripwire":
		return fmt.Sprintf("build the app, then call `verify_fix` with appId %d, itemId `T-canaries` and build set to true; `closed_source_only` is not the same as closed.", appID)
	case "maze":
		return fmt.Sprintf("call `verify_fix` with appId %d and each protection item id. `M-trap` stays `still_open` until a person publishes its content: report that as a human step, not a failure.", appID)
	case "perimeter":
		return fmt.Sprintf("call `verify_fix` with appId %d and itemId `P-perimeter`, passing the upstream address; then list the deploy steps a person still has to do.", appID)
	case "build":
		return fmt.Sprintf("call `verify_fix` with appId %d and itemId `H-build`; `closed` means there is nothing left to harden in the build config.", appID)
	}
	return ""
}

// handoffRefusal is an error with the HTTP status the launcher answers.
type handoffRefusal struct {
	status int
	err    error
}

func (e handoffRefusal) Error() string { return e.err.Error() }
func (e handoffRefusal) Unwrap() error { return e.err }

func refuse(status int, format string, args ...any) error {
	return handoffRefusal{status: status, err: fmt.Errorf(format, args...)}
}

// writeRefusal answers err when it carries a status, and reports whether it did.
func writeRefusal(w http.ResponseWriter, err error) bool {
	var r handoffRefusal
	if errors.As(err, &r) {
		writeError(w, r.status, r.err)
		return true
	}
	return false
}

// pendingItem is one row of GET /api/agent/pending, matching the UI's shape.
type pendingItem struct {
	ID      string `json:"id"`
	Section string `json:"section"`
	Title   string `json:"title"`
	Status  string `json:"status"`
}

// pendingItems lists every change the app still needs, in the launcher's order.
// It reads what each section already stores; it never scans, builds or writes.
func pendingItems(ctx context.Context, st *store.Store, bridge *perimeterBridge, app store.App) ([]pendingItem, error) {
	out := []pendingItem{}

	if item, ok, err := pendingPerimeter(ctx, st, bridge, app); err != nil {
		return nil, err
	} else if ok {
		out = append(out, item)
	}

	findings, err := storedFindings(ctx, st, app.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		out = append(out, pendingItem{
			ID: fixplan.DragnetItemID(f), Section: "dragnet", Title: fixplan.DragnetTitle(f), Status: string(f.Severity),
		})
	}

	plan, ok, err := carbon.LoadPlan(ctx, st, app.ID)
	if err != nil {
		return nil, err
	}
	if ok {
		for _, it := range plan.Items {
			if it.Status == carbon.ItemVerified || it.Status == carbon.ItemSkipped {
				continue
			}
			out = append(out, pendingItem{ID: it.ID, Section: "carbon", Title: it.Title, Status: it.Status})
		}
	}

	fs, err := fortifyStateOf(ctx, st, app, fortifyOpts{})
	if err != nil {
		return nil, err
	}
	var tripwireItems, mazeItems []pendingItem
	for _, it := range fs.Plan.Items {
		if !protectionPending(it.Status) {
			continue
		}
		item := pendingItem{ID: it.ID, Title: it.Title, Status: it.Status}
		switch it.ID {
		case protect.ItemCanaries:
			item.Section = "tripwire"
			tripwireItems = append(tripwireItems, item)
		case protect.ItemHonest, protect.ItemTrap:
			item.Section = "maze"
			mazeItems = append(mazeItems, item)
		}
	}
	out = append(out, tripwireItems...)
	out = append(out, mazeItems...)

	// H-build has no plan of its own: the build config either still has
	// something to harden or it does not. A URL-only app has no config to read.
	if strings.TrimSpace(app.Root) != "" {
		fx, err := dragnet.HardenBuild(app.Root)
		switch {
		case err == nil:
			out = append(out, pendingItem{ID: itemHardenBuild, Section: "build", Title: fx.Title, Status: "needs change"})
		case !dragnet.IsNoFix(err):
			return nil, err
		}
	}

	// Lineup cases are not part of "Protect everything": a case needs its own
	// folder and its own tools, so it launches from the case view only.
	return out, nil
}

// protectionPending reports whether a Fortify protection still needs work.
// Applied and present are done, and not_applicable is not this app's work.
func protectionPending(status string) bool {
	switch status {
	case protect.StatusApplied, protect.StatusPresent, protect.StatusNotApplicable:
		return false
	}
	return true
}

// pendingGatewayTimeout bounds the pending list's live check: a gateway that
// does not answer quickly is not protecting anything right now, and the list has
// to stay responsive.
const pendingGatewayTimeout = 3 * time.Second

// pendingPerimeter lists P-perimeter unless the app's gateway answers right now
// and its last self-test passed without a bypass. A saved target is not a
// gateway in front: only a live /status and a passing test together prove that
// traffic goes through it.
func pendingPerimeter(ctx context.Context, st *store.Store, bridge *perimeterBridge, app store.App) (pendingItem, bool, error) {
	target, ok := launchPerimeterTarget(ctx, st, bridge, app)
	if ok {
		live := perimeterAnswersNow(ctx, bridge, target)
		raw, _, found, err := st.PerimeterSelftest(ctx, app.ID)
		if err != nil {
			return pendingItem{}, false, err
		}
		status := "self-test not run"
		if found {
			var last selftestResult
			if err := json.Unmarshal(raw, &last); err != nil {
				return pendingItem{}, false, err
			}
			// A pass with a bypass is not done: traffic still reaches the app
			// without going through the gateway, which is the one thing the test
			// exists to catch.
			if live && last.Pass && !last.Bypass {
				return pendingItem{}, false, nil
			}
			switch {
			case last.Bypass:
				status = "bypass found"
			case !last.Pass:
				status = "self-test not passed"
			}
		}
		if !live {
			status = "gateway not answering"
		}
		return pendingItem{
			ID: itemPerimeter, Section: "perimeter", Title: "Put Perimeter in front of your app", Status: status,
		}, true, nil
	}
	return pendingItem{
		ID: itemPerimeter, Section: "perimeter", Title: "Put Perimeter in front of your app", Status: "not connected",
	}, true, nil
}

// perimeterAnswersNow asks the app's gateway for its /status, with a short bound.
// A stored self-test proves a past answer; this is the one that matters to the
// pending list, and a gateway that is down is not in front of anything.
func perimeterAnswersNow(ctx context.Context, bridge *perimeterBridge, target store.PerimeterTarget) bool {
	if bridge == nil {
		return false
	}
	client, err := bridge.clientFor(target)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, pendingGatewayTimeout)
	defer cancel()
	var status perimeterStatus
	if err := client.jsonCall(ctx, http.MethodGet, "/status", nil, &status); err != nil {
		return false
	}
	bridge.cacheStatus(target.AppID, status)
	return true
}

// dedupStrings keeps the values once each, in the order given, dropping blanks.
func dedupStrings(xs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, raw := range xs {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// storedFindings lists the open findings of the app's last Dragnet report, or of
// the findings table when the report is not cached (as GET /api/dragnet/report does).
func storedFindings(ctx context.Context, st *store.Store, appID int64) ([]dragnet.Finding, error) {
	rep, cached, err := st.LoadReport(ctx, appID)
	if err != nil {
		return nil, err
	}
	if cached {
		var open []dragnet.Finding
		for _, f := range rep.Findings {
			if !f.Accepted {
				open = append(open, f)
			}
		}
		return open, nil
	}
	return st.ListFindings(ctx, appID)
}
