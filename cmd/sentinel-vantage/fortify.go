package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/protect"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// registerFortifyRoutes serves Fortify: the app-specific protections Sentinel
// recommends on top of what Tripwire, Maze and Perimeter already do. Nothing
// here is a finding: no item is scored, counted in Exposure, or added to the
// Dragnet report.
//
// A plan is derived on read, so a folder that changed since the last look is
// never described by a stale answer. Patches are written only on apply, and the
// trap's content is published only by a person through this route — no MCP tool
// can sign and ship it.
func registerFortifyRoutes(mux *http.ServeMux, st *store.Store, loadAISettings func(context.Context) (store.AISettings, error)) {
	mux.HandleFunc("GET /api/fortify/plan", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		app, err := st.GetApp(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		// A URL app's honest files are checked on the wire; a folder app is read
		// from disk. Reading never creates the signing key: a plan is a read.
		fs, err := fortifyStateOf(r.Context(), st, app, fortifyOpts{Live: true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, fs.view())
	})

	mux.HandleFunc("PUT /api/fortify/settings", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID        int64  `json:"appId"`
			CanonicalURL string `json:"canonicalUrl"`
			Contact      string `json:"contact"`
			License      string `json:"license"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		canonical := strings.TrimSpace(body.CanonicalURL)
		license, contact, err := normalizeTerms(body.License, body.Contact)
		if err != nil {
			if !writeTermsError(w, err) {
				writeError(w, http.StatusUnprocessableEntity, err)
			}
			return
		}
		// Every value is written verbatim into a plain ASCII file an agent reads,
		// so the form is validated with the same rule the writer applies.
		if !protect.UsableCanonicalURL(canonical) {
			writeError(w, http.StatusBadRequest, errors.New("the canonical URL must be empty or an http:// or https:// address of at most 200 printable characters"))
			return
		}
		if !protect.UsableContact(contact) {
			writeError(w, http.StatusBadRequest, errors.New("the contact must be empty or printable ASCII, 120 characters at most"))
			return
		}
		if !protect.UsableLicense(license) {
			writeError(w, http.StatusBadRequest, errors.New("the licence must be empty or printable ASCII, 200 characters at most"))
			return
		}
		// The stored trap prefix is kept: the settings form never sends it, and
		// wiping it would move a deployed middleware out from under its content.
		row, _, err := st.FortifySettings(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// The licence and contact belong to the app (Maze's terms editor writes the
		// same fields), so both screens show one answer; the Fortify row keeps only
		// what is Fortify's own.
		row.CanonicalURL, row.Contact, row.License = canonical, "", ""
		if err := st.SaveFortifySettings(r.Context(), app.ID, row); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		app, err = st.UpdateApp(r.Context(), app.ID, store.AppPatch{License: &license, Contact: &contact})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		fs, err := fortifyStateOf(r.Context(), st, app, fortifyOpts{Live: true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, fs.view())
	})

	mux.HandleFunc("POST /api/fortify/preview", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64  `json:"appId"`
			ID    string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		id := strings.TrimSpace(body.ID)
		if !knownFortifyID(id) {
			writeError(w, http.StatusBadRequest, fmt.Errorf("unknown protection %q", body.ID))
			return
		}
		// Previewing is a step towards writing, so it may create the signing key
		// the trap middleware embeds; it changes no app file.
		fs, err := fortifyStateOf(r.Context(), st, app, fortifyOpts{CreateKey: true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		cans, err := fs.canariesFor(r.Context(), st, id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		fx, err := protect.PatchFor(fs.App, fs.Settings, id, cans, fs.public())
		if fortifyRefused(w, err) {
			return
		}
		files := fx.Files
		if files == nil {
			files = []string{}
		}
		out := map[string]any{
			"id": id, "diff": fx.Diff, "files": files, "hash": tripwire.DiffHash(fx.Diff),
		}
		// The trap's decoys are listed for the reviewer once the content is
		// published; before that there is nothing to list.
		if id == protect.ItemTrap && fs.App.Root != "" {
			if t, err := protect.ReadTrap(fs.App.Root, fs.public()); err == nil && len(t.Decoys) > 0 {
				out["decoys"] = t.Decoys
			}
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /api/fortify/apply", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID  int64    `json:"appId"`
			IDs    []string `json:"ids"`
			Branch *bool    `json:"branch"`
			Hash   string   `json:"hash"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		onBranch := body.Branch == nil || *body.Branch
		ids := dedupStrings(body.IDs)
		if len(ids) == 0 {
			writeError(w, http.StatusBadRequest, errors.New("choose at least one protection to apply"))
			return
		}
		for _, id := range ids {
			if !knownFortifyID(id) {
				writeError(w, http.StatusBadRequest, fmt.Errorf("unknown protection %q", id))
				return
			}
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if strings.TrimSpace(app.Root) == "" {
			writeError(w, http.StatusConflict, errors.New("this app has no source folder to apply a protection to"))
			return
		}
		fs, err := fortifyStateOf(r.Context(), st, app, fortifyOpts{CreateKey: true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		cans, err := fs.canariesFor(r.Context(), st, ids...)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// A single item applied with the hash the reviewer saw is refused when the
		// tree would now produce a different patch: nobody read the new diff.
		if len(ids) == 1 && strings.TrimSpace(body.Hash) != "" {
			if fx, err := protect.PatchFor(fs.App, fs.Settings, ids[0], cans, fs.public()); err == nil &&
				tripwire.DiffHash(fx.Diff) != strings.TrimSpace(body.Hash) {
				writeError(w, http.StatusConflict,
					errors.New("the patch changed since the preview; preview it again and review the new diff"))
				return
			}
		}

		// One branch for the whole run, cut right before the first write, so an
		// unsure reviewer gets the same review command apply-all gives them.
		git := dragnet.InspectGit(app.Root)
		inBranch := onBranch && git.Repo && !git.Detached && git.HasCommits

		applied := make([]fortifyApplied, 0, len(ids))
		skipped := make([]fortifySkipped, 0)
		var branchName, from string

		for _, id := range ids {
			fx, err := protect.PatchFor(fs.App, fs.Settings, id, cans, fs.public())
			switch {
			case errors.Is(err, protect.ErrApplied):
				skipped = append(skipped, fortifySkipped{ID: id, Reason: "already applied: nothing left to write"})
				continue
			case errors.Is(err, protect.ErrNotApplicable):
				skipped = append(skipped, fortifySkipped{ID: id, Reason: "this protection does not apply to this app"})
				continue
			case errors.Is(err, protect.ErrAgentOnly):
				skipped = append(skipped, fortifySkipped{ID: id, Reason: "no generator for this stack; hand it to your coding agent"})
				continue
			case err != nil:
				skipped = append(skipped, fortifySkipped{ID: id, Reason: err.Error()})
				continue
			}
			if inBranch {
				dirty, err := fortifyDirty(app.Root, fx.Files)
				if err != nil {
					skipped = append(skipped, fortifySkipped{ID: id, Reason: "could not check the tree: " + err.Error()})
					continue
				}
				if len(dirty) > 0 {
					skipped = append(skipped, fortifySkipped{ID: id, Reason: "has uncommitted changes: commit or stash them first"})
					continue
				}
			}
			if err := fortifyWrite(fs, id, fx, cans); err != nil {
				skipped = append(skipped, fortifySkipped{ID: id, Reason: "could not write it: " + err.Error()})
				continue
			}
			if inBranch {
				if branchName == "" {
					name, err := fortifyFreeBranch(app.Root, "sentinel/fortify-"+time.Now().UTC().Format("20060102-150405"))
					if err != nil {
						// The write already happened; undo it rather than leave an
						// uncommitted patch nobody asked to have in the tree.
						if rerr := fortifyRestore(app.Root, fx.Files); rerr != nil {
							log.Printf("vantage: fortify: restore %v: %v", fx.Files, rerr)
						}
						skipped = append(skipped, fortifySkipped{ID: id, Reason: "could not create the branch: " + err.Error()})
						continue
					}
					if _, err := fortifyGit(app.Root, "checkout", "-b", name); err != nil {
						if rerr := fortifyRestore(app.Root, fx.Files); rerr != nil {
							log.Printf("vantage: fortify: restore %v: %v", fx.Files, rerr)
						}
						skipped = append(skipped, fortifySkipped{ID: id, Reason: "could not create the branch: " + err.Error()})
						continue
					}
					branchName, from = name, git.Branch
				}
				if err := fortifyCommit(app.Root, fx.Files, fx.Title); err != nil {
					if rerr := fortifyRestore(app.Root, fx.Files); rerr != nil {
						log.Printf("vantage: fortify: restore %v: %v", fx.Files, rerr)
					}
					skipped = append(skipped, fortifySkipped{ID: id, Reason: "could not commit: " + err.Error()})
					continue
				}
			}
			files := fx.Files
			if files == nil {
				files = []string{}
			}
			applied = append(applied, fortifyApplied{ID: id, Title: fx.Title, Files: files})
			if id == protect.ItemCanaries {
				// The owner's own repository is not news to them: once Tripwire's
				// marks are in a GitHub repo, the radar stops reporting it.
				fortifyIgnoreOwnRepo(r.Context(), st, app.Root)
			}
		}

		// A branch that ended up carrying nothing is removed again, so the user is
		// never left on a branch with no commit.
		if branchName != "" && len(applied) == 0 {
			if _, err := fortifyGit(app.Root, "checkout", from); err != nil {
				log.Printf("vantage: fortify: return to %s: %v", from, err)
			} else if _, err := fortifyGit(app.Root, "branch", "-D", branchName); err != nil {
				log.Printf("vantage: fortify: delete %s: %v", branchName, err)
			}
			branchName, from = "", ""
		}

		after, err := fortifyStateOf(r.Context(), st, app, fortifyOpts{})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		resp := map[string]any{"applied": applied, "skipped": skipped, "plan": after.view()}
		if branchName != "" {
			resp["branch"] = branchName
			resp["from"] = from
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("POST /api/fortify/trap/publish", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if strings.TrimSpace(app.Root) == "" {
			writeError(w, http.StatusConflict, errors.New("this app has no source folder to publish trap content into"))
			return
		}
		// The signed content carries the marks Sentinel later searches for. In a
		// repository it has to be ignored first, or a person's next `git add -A`
		// publishes the answer key alongside the app.
		if err := fortifyTrapIgnored(app.Root); err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "apply Set a robots trap first, or add .sentinel/ to .gitignore",
			})
			return
		}
		fs, err := fortifyStateOf(r.Context(), st, app, fortifyOpts{CreateKey: true})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		cans, err := tripwire.Ensure(r.Context(), st, app, 3)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Drafting uses the provider the settings screen chose; with none, the
		// templates, so publishing works on a machine with no model.
		var client ai.Client
		if loadAISettings != nil {
			if set, serr := loadAISettings(r.Context()); serr != nil {
				log.Printf("vantage: fortify: AI settings: %v (templates will draft the decoys)", serr)
			} else if p, ok := providerFromSettings(set); ok {
				client = ai.New(p)
			}
		}
		trap, problems, err := protect.DraftTrap(r.Context(), client, fs.App, fs.Settings, tripwire.ForMaze(cans), time.Now())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// The linter is the gate: a blocking problem is never signed, exactly as
		// Maze's approve route refuses a blocked bundle.
		if maze.Blocking(problems) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"problems": problems,
				"error":    "the trap content has blocking problems and was not signed",
			})
			return
		}
		if len(fs.Key) != ed25519.PrivateKeySize {
			writeError(w, http.StatusInternalServerError, errors.New("the Maze signing key is not available, so the trap content cannot be signed"))
			return
		}
		abs, err := protect.WriteTrap(app.Root, trap, fs.Key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		rel := abs
		if r2, rerr := filepath.Rel(app.Root, abs); rerr == nil {
			rel = filepath.ToSlash(r2)
		}
		decoys := trap.Decoys
		if decoys == nil {
			decoys = []maze.Decoy{}
		}
		if problems == nil {
			problems = []maze.Problem{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"path": rel, "decoys": decoys, "rotation": trap.Rotation, "problems": problems,
		})
	})
}

// fortifyOpts says how much a read of the app's Fortify inputs may do. Reading a
// plan never writes anything into the user's home; a write action may create the
// install's Maze key, because the middleware it adds embeds the public half.
type fortifyOpts struct {
	Live      bool // check a URL app's honest files on the wire
	CreateKey bool // a write action may create the signing key
}

// fortifyState is one app's Fortify inputs and the plan they produce.
type fortifyState struct {
	App      protect.App
	Store    store.App
	Row      store.FortifySettingsRow
	Settings protect.Settings
	Cans     []tripwire.Canary
	Key      ed25519.PrivateKey
	Plan     protect.Plan
}

// public is the half of the signing key the middleware embeds and every
// verification needs. Nil when the install has no key yet.
func (f fortifyState) public() ed25519.PublicKey {
	if len(f.Key) != ed25519.PrivateKeySize {
		return nil
	}
	return f.Key.Public().(ed25519.PublicKey)
}

// view is the answer GET and PUT share: the plan, plus the settings it was built
// from. The stored values are returned as stored (an empty field means "use the
// default"), and the trap prefix is the resolved one, because it names a real
// route the user may need to see.
func (f fortifyState) view() fortifyPlanView {
	items := f.Plan.Items
	if items == nil {
		items = []protect.Item{}
	}
	return fortifyPlanView{
		Profile: f.Plan.Profile,
		Items:   items,
		Trap:    f.Plan.Trap,
		Settings: fortifySettingsView{
			CanonicalURL: f.Row.CanonicalURL,
			Contact:      f.Row.Contact,
			License:      f.Row.License,
			TrapPrefix:   f.Settings.TrapPrefix,
		},
	}
}

// canariesFor materializes the marks one item needs. Tripwire's own generate
// route works the same way: a first plant invents the marks and stores them, and
// a later one reuses them, so the Tripwire screen and Fortify name one set.
func (f fortifyState) canariesFor(ctx context.Context, st *store.Store, ids ...string) ([]tripwire.Canary, error) {
	for _, id := range ids {
		if id == protect.ItemCanaries {
			return tripwire.Ensure(ctx, st, f.Store, 3)
		}
	}
	return f.Cans, nil
}

// fortifyStateOf loads what a Fortify route needs and, when it can, the plan the
// inputs produce.
//
// The trap prefix is generated once and saved, so a middleware that already reads
// it never sees it move. A plan is derived from the tree every time, so the only
// thing cached is that prefix.
func fortifyStateOf(ctx context.Context, st *store.Store, app store.App, opts fortifyOpts) (fortifyState, error) {
	row, _, err := st.FortifySettings(ctx, app.ID)
	if err != nil {
		return fortifyState{}, err
	}
	papp := protect.App{ID: app.ID, Name: app.Name, Root: app.Root, URL: app.URL, Kind: "url"}
	if strings.TrimSpace(app.Root) != "" {
		papp.Kind = "folder"
	}
	cans, err := tripwire.List(ctx, st, app.ID)
	if err != nil {
		return fortifyState{}, err
	}
	// The app's own terms win; a value saved by Fortify before the apps table had
	// them is the fallback, so nothing an owner typed is lost.
	contact, license := strings.TrimSpace(app.Contact), strings.TrimSpace(app.License)
	if contact == "" {
		contact = row.Contact
	}
	if license == "" {
		license = row.License
	}
	row.Contact, row.License = contact, license
	fs := fortifyState{
		App:   papp,
		Store: app,
		Row:   row,
		Settings: protect.Settings{
			CanonicalURL: row.CanonicalURL,
			Contact:      contact,
			License:      license,
			TrapPrefix:   row.TrapPrefix,
		},
		Cans: cans,
	}
	fs.Key = fortifyKey(opts.CreateKey)
	if papp.Kind == "folder" || opts.Live {
		plan, err := protect.BuildPlan(ctx, papp, fs.Settings, cans, fs.public(), fortifyHTTPClient)
		if err != nil {
			return fortifyState{}, err
		}
		fs.Plan = plan
		if fs.Settings.TrapPrefix == "" && plan.Trap.Prefix != "" {
			row.TrapPrefix = plan.Trap.Prefix
			if err := st.SaveFortifySettings(ctx, app.ID, row); err != nil {
				return fortifyState{}, err
			}
			fs.Row = row
		}
		fs.Settings.TrapPrefix = plan.Trap.Prefix
	}
	return fs, nil
}

// fortifyHTTPClient bounds what a URL app's honest-file check can cost.
var fortifyHTTPClient = &http.Client{Timeout: 5 * time.Second}

// fortifyKey returns the install's Maze key. A read never creates one: a plan is
// a read, and writing a key into the user's home because a screen opened would be
// a surprise. create lets the first write action make it.
func fortifyKey(create bool) ed25519.PrivateKey {
	if _, err := os.Stat(maze.KeyPath()); err != nil && !create {
		return nil
	}
	key, err := maze.LoadOrCreateKey()
	if err != nil {
		log.Printf("vantage: fortify: signing key unavailable: %v", err)
		return nil
	}
	return key
}

// fortifyRefused answers a refused patch and reports whether it did: the three
// sentinels the contract names are a 409 with a code the preview dialog reads,
// and anything else is the caller's tree state, a 400 with the package's own
// sentence.
func fortifyRefused(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, protect.ErrApplied):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "applied", "error": err.Error()})
	case errors.Is(err, protect.ErrNotApplicable), errors.Is(err, tripwire.ErrNoSource):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "not_applicable", "error": err.Error()})
	case errors.Is(err, protect.ErrAgentOnly):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "agent_only", "error": err.Error()})
	default:
		writeError(w, http.StatusBadRequest, err)
	}
	return true
}

// fortifyTrapIgnored reports whether publishing trap content into root is safe:
// either root is not a git repository, or `.sentinel/` is ignored there. The
// check asks git itself, so a pattern in .gitignore, .git/info/exclude or the
// user's global ignore all count.
func fortifyTrapIgnored(root string) error {
	if _, err := fortifyGit(root, "rev-parse", "--is-inside-work-tree"); err != nil {
		return nil // not a repository: nothing can commit the content
	}
	if _, err := fortifyGit(root, "check-ignore", "-q", ".sentinel/"); err == nil {
		return nil
	}
	return errors.New("the trap content is not git-ignored")
}

// fortifyWrite applies one item. Tripwire plants its own marks through the
// package the Tripwire screen uses, so both screens show the same patch; every
// other item is written by dragnet, which refuses a file whose text moved.
func fortifyWrite(fs fortifyState, id string, fx dragnet.Fix, cans []tripwire.Canary) error {
	if id == protect.ItemCanaries {
		_, err := tripwire.Apply(fs.Store, cans)
		return err
	}
	return dragnet.Apply(fs.App.Root, fx)
}

// knownFortifyID reports whether id is one of the three protections.
func knownFortifyID(id string) bool {
	switch id {
	case protect.ItemCanaries, protect.ItemHonest, protect.ItemTrap:
		return true
	}
	return false
}

// fortifyGit runs git in root and returns its trimmed stdout. Stderr goes into
// the error, so a refusal says what git said instead of an exit code.
func fortifyGit(root string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(string(out)), nil
}

// fortifyDirty lists the files among files with changes not in HEAD. A branch cut
// from HEAD would otherwise carry someone else's half-finished edit into the
// commit, so those items are skipped instead of committed.
func fortifyDirty(root string, files []string) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	out, err := fortifyGit(root, append([]string{"status", "--porcelain", "--untracked-files=normal", "--"}, files...)...)
	if err != nil {
		return nil, err
	}
	var dirty []string
	for _, line := range strings.Split(out, "\n") {
		if len(line) < 4 {
			continue
		}
		// Porcelain v1: two status columns, a space, then the path.
		dirty = append(dirty, strings.Trim(strings.TrimSpace(line[3:]), `"`))
	}
	return dirty, nil
}

// fortifyFreeBranch returns base, or base-2, base-3… when the name is taken: a
// branch that already exists means the same run happened twice.
func fortifyFreeBranch(root, base string) (string, error) {
	for n := 1; n < 100; n++ {
		name := base
		if n > 1 {
			name = base + "-" + strconv.Itoa(n)
		}
		if _, err := fortifyGit(root, "rev-parse", "--verify", "--quiet", "refs/heads/"+name); err != nil {
			return name, nil
		}
	}
	return "", fmt.Errorf("no free branch name for %s", base)
}

// fortifyCommit stages the files one protection wrote and commits them alone.
func fortifyCommit(root string, files []string, title string) error {
	if len(files) == 0 {
		return nil
	}
	msg := "sentinel: " + strings.TrimSpace(title)
	if strings.TrimSpace(title) == "" {
		msg = "sentinel: protection"
	}
	if _, err := fortifyGit(root, append([]string{"add", "--"}, files...)...); err != nil {
		return err
	}
	_, err := fortifyGit(root, append([]string{"commit", "-m", msg, "--"}, files...)...)
	return err
}

// fortifyRestore puts the files a failed item wrote back the way HEAD has them,
// and removes the ones that did not exist before.
//
// The tree object is named relative to the folder git runs in (`HEAD:./rel`), not
// to the repository top: an app whose folder sits below the top would otherwise
// match nothing, look untracked, and be deleted instead of restored.
func fortifyRestore(root string, files []string) error {
	if len(files) == 0 {
		return nil
	}
	_, _ = fortifyGit(root, append([]string{"reset", "--quiet", "--"}, files...)...)
	for _, rel := range files {
		if !fortifyInHead(root, rel) {
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil && !os.IsNotExist(err) {
				return err
			}
			continue
		}
		if _, err := fortifyGit(root, "checkout", "HEAD", "--", rel); err != nil {
			return err
		}
	}
	return nil
}

// fortifyInHead reports whether rel exists in HEAD as seen from root.
func fortifyInHead(root, rel string) bool {
	if _, err := fortifyGit(root, "cat-file", "-e", "HEAD:./"+rel); err == nil {
		return true
	}
	// A file the repository tracks above the app folder is still that folder's
	// file: fall back to the top-relative name before calling it untracked.
	top, err := fortifyGit(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return false
	}
	abs := filepath.Join(root, filepath.FromSlash(rel))
	fromTop, err := filepath.Rel(top, abs)
	if err != nil {
		return false
	}
	_, err = fortifyGit(root, "cat-file", "-e", "HEAD:"+filepath.ToSlash(fromTop))
	return err == nil
}

// fortifyIgnoreOwnRepo adds the app's own GitHub repository to Nightscope's
// ignore list. It is the owner's code: the radar must not report it back to them,
// and Nightscope's defaults already name Sentinel's own repo for that reason.
func fortifyIgnoreOwnRepo(ctx context.Context, st *store.Store, root string) {
	repo, ok := fortifyGitHubRepo(root)
	if !ok {
		return
	}
	set, err := nightscope.LoadSettings(ctx, st)
	if err != nil {
		log.Printf("vantage: fortify: nightscope settings: %v", err)
		return
	}
	for _, r := range set.IgnoreRepos {
		if strings.EqualFold(strings.TrimSpace(r), repo) {
			return
		}
	}
	next := append(append([]string(nil), set.IgnoreRepos...), repo)
	if err := st.SaveNightscopeSettings(ctx, store.NightscopeSettings{
		WebhookURL:    set.WebhookURL,
		IgnoreRepos:   nightscope.JoinList(next),
		OwnListings:   nightscope.JoinList(set.OwnListings),
		Sources:       nightscope.JoinList(set.Enabled),
		IntervalHours: set.IntervalHours,
	}); err != nil {
		log.Printf("vantage: fortify: save nightscope settings: %v", err)
	}
}

// fortifyGitHubRepo reads origin and answers owner/name when it is a GitHub repo.
func fortifyGitHubRepo(root string) (string, bool) {
	raw, err := fortifyGit(root, "remote", "get-url", "origin")
	if err != nil {
		return "", false
	}
	return parseGitHubRemote(raw)
}

// gitHubRemoteRe matches the three shapes git writes for a GitHub remote: the
// https URL, the scp-like git@ and the ssh URL.
var gitHubRemoteRe = regexp.MustCompile(`^(?:(?:https?|ssh)://)?(?:[^@/\s]+@)?github\.com[:/]+([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// parseGitHubRemote reduces a remote URL to owner/name. Anything that is not
// GitHub (a local path, another host) is refused: the ignore list is about the
// owner's own repository, not every remote.
func parseGitHubRemote(raw string) (string, bool) {
	m := gitHubRemoteRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil || m[1] == "" || m[2] == "" {
		return "", false
	}
	return m[1] + "/" + m[2], true
}

// fortifyPlanView is what a plan read answers, and what apply embeds as its new
// plan. Setting names match the frontend's FortifySettings.
type fortifyPlanView struct {
	Profile  protect.Profile     `json:"profile"`
	Items    []protect.Item      `json:"items"`
	Trap     protect.TrapState   `json:"trap"`
	Settings fortifySettingsView `json:"settings"`
}

type fortifySettingsView struct {
	CanonicalURL string `json:"canonicalUrl"`
	Contact      string `json:"contact"`
	License      string `json:"license"`
	TrapPrefix   string `json:"trapPrefix"`
}

// fortifyApplied is one protection a run wrote.
type fortifyApplied struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Files []string `json:"files"`
}

// fortifySkipped is one protection a run did not write, and why.
type fortifySkipped struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}
