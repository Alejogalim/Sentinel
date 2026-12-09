package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// perimeterAPI is the core's side of Perimeter: the target table, the relay to
// one gateway's admin API, and the setup card's package step. It answers with the
// gateway's own numbers and never invents one.
type perimeterAPI struct {
	st        *store.Store
	bridge    *perimeterBridge
	appByID   func(w http.ResponseWriter, r *http.Request, id int64) (store.App, bool)
	writeJSON func(w http.ResponseWriter, status int, v any)
	writeErr  func(w http.ResponseWriter, status int, err error)
}

// registerPerimeterRoutes wires every Perimeter route. It is called before the
// catch-all /api/perimeter/ proxy, which stays for old paths; the specific
// patterns win over it either way.
func registerPerimeterRoutes(
	mux *http.ServeMux,
	st *store.Store,
	bridge *perimeterBridge,
	appByID func(w http.ResponseWriter, r *http.Request, id int64) (store.App, bool),
	writeJSON func(w http.ResponseWriter, status int, v any),
	writeError func(w http.ResponseWriter, status int, err error),
) {
	if bridge == nil {
		bridge = newPerimeterBridge(st, nil)
	}
	a := &perimeterAPI{st: st, bridge: bridge, appByID: appByID, writeJSON: writeJSON, writeErr: writeError}

	mux.HandleFunc("GET /api/perimeter/targets", a.handleTargets)
	mux.HandleFunc("POST /api/perimeter/package", a.handlePackage)
	mux.HandleFunc("PATCH /api/perimeter/targets/{id}", a.handlePatchTarget)
	mux.HandleFunc("DELETE /api/perimeter/targets/{id}", a.handleDeleteTarget)
	mux.HandleFunc("GET /api/perimeter/overview", a.handleOverview)
	mux.HandleFunc("GET /api/perimeter/clients", a.handleClients)
	mux.HandleFunc("GET /api/perimeter/clients/{id}", a.handleClient)
	mux.HandleFunc("GET /api/perimeter/activity", a.handleActivity)
	mux.HandleFunc("POST /api/perimeter/allow", a.handleAllow)
	mux.HandleFunc("POST /api/perimeter/forget", a.handleForget)
	mux.HandleFunc("GET /api/perimeter/config", a.handleGetConfig)
	mux.HandleFunc("PUT /api/perimeter/config", a.handlePutConfig)
	mux.HandleFunc("GET /api/perimeter/marks", a.handleMarks)
	mux.HandleFunc("GET /api/perimeter/stream", a.handleStream)
	mux.HandleFunc("GET /api/perimeter/alerts", a.handleAlerts)
	mux.HandleFunc("PUT /api/perimeter/alerts", a.handleAlerts)
	mux.HandleFunc("POST /api/perimeter/selftest", a.handleSelftest)
}

// appFromQuery resolves ?app= for the routes that name one.
func (a *perimeterAPI) appFromQuery(w http.ResponseWriter, r *http.Request) (store.App, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("app"))
	if raw == "" {
		a.writeErr(w, http.StatusBadRequest, errors.New("app is required"))
		return store.App{}, false
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		a.writeErr(w, http.StatusBadRequest, errors.New("app must be an app id"))
		return store.App{}, false
	}
	return a.appByID(w, r, id)
}

// targetForApp resolves the gateway in front of an app: its newest saved remote
// target, else the implicit local gateway when it fronts this app by name.
func (a *perimeterAPI) targetForApp(r *http.Request, app store.App) (store.PerimeterTarget, bool) {
	if t, ok, err := a.st.PerimeterTargetForApp(r.Context(), app.ID); err == nil && ok && strings.TrimSpace(t.AdminURL) != "" {
		return t, true
	}
	if ep, ok := a.bridge.localTarget(); ok && ep.AppID == app.ID {
		return ep, true
	}
	return store.PerimeterTarget{}, false
}

// clientFor returns the bridge's cached pinned client for a target. One
// transport per target signature means a polling screen reuses its connections
// instead of opening a fresh handshake per call.
func (a *perimeterAPI) clientFor(w http.ResponseWriter, t store.PerimeterTarget) (*perimeterClient, bool) {
	c, err := a.bridge.clientFor(t)
	if err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return nil, false
	}
	return c, true
}

// writeGatewayError maps an admin failure to the status the screen can act on:
// a wrong pin or token is something the user can fix (400), an unreachable
// gateway is not (502).
func (a *perimeterAPI) writeGatewayError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errPerimeterAuth), errors.Is(err, errPerimeterCert):
		a.writeErr(w, http.StatusBadRequest, err)
	case strings.HasPrefix(err.Error(), "cannot reach"):
		a.writeErr(w, http.StatusBadGateway, err)
	default:
		a.writeErr(w, http.StatusBadGateway, err)
	}
}

// targetView renders a target without its token.
func targetView(t store.PerimeterTarget, connected bool) perimeterTargetView {
	v := perimeterTargetView{
		ID: t.ID, AppID: t.AppID, Kind: t.Kind,
		AdminURL: t.AdminURL, PublicURL: t.PublicURL,
		CertSHA256: t.CertSHA256, LastError: t.LastError, Connected: connected,
	}
	if !t.LastOKAt.IsZero() {
		v.LastOKAt = t.LastOKAt.UTC().Format(time.RFC3339)
	}
	return v
}

// isConnected is the stored answer: the last probe succeeded and no later one
// failed.
func isConnected(t store.PerimeterTarget) bool {
	return !t.LastOKAt.IsZero() && strings.TrimSpace(t.LastError) == ""
}

func (a *perimeterAPI) handleTargets(w http.ResponseWriter, r *http.Request) {
	out := []perimeterTargetView{}
	local := localPerimeterEndpoint()
	localApp := int64(0)
	localConnected := false
	if ep, ok := a.bridge.localTarget(); ok {
		local = ep
		localApp = ep.AppID
		localConnected = true
	}
	a.bridge.mu.Lock()
	localOK, localErr := a.bridge.localOK, a.bridge.localErr
	a.bridge.mu.Unlock()
	local.AppID = localApp
	local.LastError = localErr
	local.LastOKAt = localOK
	out = append(out, targetView(local, localConnected))

	targets, err := a.st.PerimeterTargets(r.Context())
	if err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	for _, t := range targets {
		out = append(out, targetView(t, isConnected(t)))
	}
	a.writeJSON(w, http.StatusOK, out)
}

// handlePackage writes a gateway package for a server and remembers the pending
// target. The token is stored in SQLite and never returned: the answer carries
// the fingerprint and the three steps, and nothing a browser could replay.
func (a *perimeterAPI) handlePackage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		AppID     int64  `json:"appId"`
		Dir       string `json:"dir"`
		Upstream  string `json:"upstream"`
		AdminHost string `json:"adminHost"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	app, ok := a.appByID(w, r, body.AppID)
	if !ok {
		return
	}
	if !filepath.IsAbs(strings.TrimSpace(body.Dir)) {
		a.writeErr(w, http.StatusBadRequest, errors.New("dir must be an absolute path"))
		return
	}
	if strings.TrimSpace(body.Upstream) == "" {
		a.writeErr(w, http.StatusBadRequest, errors.New("upstream is required"))
		return
	}
	cfg := perimeter.DefaultConfig()
	cfg.Upstream = strings.TrimSpace(body.Upstream)
	cfg.App = app.Name
	res, err := perimeter.WritePackage(body.Dir, cfg, perimeter.PackageOptions{
		AdminHost:  strings.TrimSpace(body.AdminHost),
		BundlePath: appMazeBundlePath(app),
	})
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			a.writeErr(w, http.StatusConflict, errors.New("package files already exist in dir"))
			return
		}
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	target, err := a.st.CreatePerimeterTarget(r.Context(), store.PerimeterTarget{
		AppID:      app.ID,
		Kind:       "remote",
		Token:      res.Token,
		CertSHA256: res.CertSHA256,
	})
	if err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, map[string]any{
		"targetId":   target.ID,
		"dir":        body.Dir,
		"files":      res.Files,
		"certSha256": res.CertSHA256,
		"steps": []string{
			"On your server: cd " + body.Dir + " && docker compose up -d",
			"Open TCP 7701 only to your own IP address.",
			"Paste the admin address and the public URL here, then run the self-test.",
		},
	})
}

// handlePatchTarget saves the address a package was started for and proves it
// with a /status call. The address is saved first, so a mistyped host is kept
// and can be corrected instead of lost.
func (a *perimeterAPI) handlePatchTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		a.writeErr(w, http.StatusNotFound, errors.New("unknown perimeter target"))
		return
	}
	current, ok, err := a.st.PerimeterTargetByID(r.Context(), id)
	if err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		a.writeErr(w, http.StatusNotFound, errors.New("unknown perimeter target"))
		return
	}
	var body struct {
		AdminURL  string `json:"adminUrl"`
		PublicURL string `json:"publicUrl"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	// Everything is validated before anything is written: a bad address must not
	// wipe the one that worked.
	adminURL := strings.TrimSuffix(strings.TrimSpace(body.AdminURL), "/")
	if adminURL == "" {
		a.writeErr(w, http.StatusBadRequest, errors.New("adminUrl is required"))
		return
	}
	if err := validateAdminURL(adminURL, current.Token); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	publicURL := strings.TrimSuffix(strings.TrimSpace(body.PublicURL), "/")
	if publicURL != "" {
		if err := validatePublicURL(publicURL); err != nil {
			a.writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if err := a.st.UpdatePerimeterTargetEndpoints(r.Context(), id, adminURL, publicURL); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			a.writeErr(w, http.StatusNotFound, errors.New("unknown perimeter target"))
			return
		}
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	current.AdminURL = adminURL
	current.PublicURL = publicURL
	client, ok := a.clientFor(w, current)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	var status perimeterStatus
	if err := client.jsonCall(ctx, "GET", "/status", nil, &status); err != nil {
		_ = a.st.MarkPerimeterTarget(r.Context(), id, time.Time{}, err.Error())
		a.writeGatewayError(w, err)
		return
	}
	if err := a.st.MarkPerimeterTarget(r.Context(), id, time.Now().UTC(), ""); err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.bridge.cacheStatus(current.AppID, status)
	a.writeJSON(w, http.StatusOK, status)
}

func (a *perimeterAPI) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		a.writeErr(w, http.StatusNotFound, errors.New("unknown perimeter target"))
		return
	}
	if err := a.st.DeletePerimeterTarget(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			a.writeErr(w, http.StatusNotFound, errors.New("unknown perimeter target"))
			return
		}
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleOverview is the screen's one read: which gateway fronts this app, whether
// it answers, its /status, what needs the user, and the last self-test.
func (a *perimeterAPI) handleOverview(w http.ResponseWriter, r *http.Request) {
	app, ok := a.appFromQuery(w, r)
	if !ok {
		return
	}
	target, hasTarget := a.targetForApp(r, app)

	var (
		view      *perimeterTargetView
		connected bool
		status    *perimeterStatus
	)
	if hasTarget {
		client, err := a.bridge.clientFor(target)
		if err == nil {
			ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
			var live perimeterStatus
			err = client.jsonCall(ctx, "GET", "/status", nil, &live)
			cancel()
			if err == nil {
				connected = true
				status = &live
				a.bridge.cacheStatus(app.ID, live)
				if target.ID > 0 {
					_ = a.st.MarkPerimeterTarget(r.Context(), target.ID, time.Now().UTC(), "")
				}
				// The gateway's public URL describes where it is reached. A
				// loopback value would make the desktop open its own machine,
				// and a remote target's address is the operator's to give, so
				// nothing from /status is saved into the target row.
				if strings.TrimSpace(target.PublicURL) == "" && !isLoopbackURL(live.PublicURL) {
					target.PublicURL = strings.TrimSpace(live.PublicURL)
				}
			} else {
				if target.ID > 0 {
					_ = a.st.MarkPerimeterTarget(r.Context(), target.ID, time.Time{}, err.Error())
				}
				target.LastError = err.Error()
			}
		} else {
			target.LastError = err.Error()
		}
		v := targetView(target, connected)
		view = &v
	}

	needs := a.needsYou(r, app, target, hasTarget, connected, status)
	result := map[string]any{
		"target":    view,
		"connected": connected,
		"status":    status,
		"needsYou":  needs,
		"hasServer": hasTarget || strings.TrimSpace(app.URL) != "",
	}
	if raw, at, found, err := a.st.PerimeterSelftest(r.Context(), app.ID); err == nil && found {
		result["lastSelftest"] = map[string]any{"result": json.RawMessage(raw), "at": at.UTC().Format(time.RFC3339)}
	}
	a.writeJSON(w, http.StatusOK, result)
}

// needsYou names everything the user can act on, in the order the screen shows
// it.
func (a *perimeterAPI) needsYou(r *http.Request, app store.App, target store.PerimeterTarget, hasTarget, connected bool, status *perimeterStatus) []perimeterNeed {
	needs := []perimeterNeed{}

	if raw, _, found, err := a.st.PerimeterSelftest(r.Context(), app.ID); err == nil && found {
		var last selftestResult
		if json.Unmarshal(raw, &last) == nil && last.Bypass {
			needs = append(needs, perimeterNeed{
				Kind:   "bypass",
				Text:   fmt.Sprintf("Traffic reaches %s without going through Perimeter.", firstText(app.URL, "the app")),
				Action: "selftest",
			})
		}
	}

	switch {
	case !hasTarget:
		needs = append(needs, perimeterNeed{
			Kind:   "not_connected",
			Text:   "Perimeter is not connected for this app.",
			Action: "connect",
		})
		return needs
	case !connected:
		reason := strings.TrimSpace(target.LastError)
		if reason == "" {
			reason = "the gateway did not answer"
		}
		needs = append(needs, perimeterNeed{
			Kind:   "gateway_down",
			Text:   fmt.Sprintf("Cannot reach the Perimeter gateway: %s.", reason),
			Action: "retry",
		})
		return needs
	}

	if status != nil {
		if !status.UpstreamUp {
			needs = append(needs, perimeterNeed{
				Kind:   "upstream_down",
				Text:   fmt.Sprintf("Perimeter cannot reach your app at %s.", firstText(status.Upstream, "the upstream address")),
				Action: "check",
			})
		}
		if status.Bundle.Source == "honest-only" {
			needs = append(needs, perimeterNeed{
				Kind:   "honest_only",
				Text:   "Perimeter is serving honest files only: no decoys mark a copier.",
				Action: "resign",
			})
		} else if bundleNewerThanServed(app, status.Bundle.Signature) {
			needs = append(needs, perimeterNeed{
				Kind:   "stale_bundle",
				Text:   "Maze has a newer signed bundle than Perimeter is serving. Re-sign and restart the gateway.",
				Action: "resign",
			})
		}
	}

	// Our own tooling gets stopped like any agent, and the fix is Allow, not a
	// new budget: only a stopped client whose label is one of ours is named, and
	// the need carries that one client id so the screen cannot allow a stranger.
	if client, err := a.bridge.clientFor(target); err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
		defer cancel()
		var clients perimeterClients
		if err := client.jsonCall(ctx, "GET", "/clients?window=1h&all=1", nil, &clients); err == nil {
			for _, c := range clients.Clients {
				if c.State != "stopped" || !ourTooling(c.UALabel, c.UA) || strings.TrimSpace(c.ID) == "" {
					continue
				}
				label := firstText(c.UALabel, "a client")
				needs = append(needs, perimeterNeed{
					Kind:     "tooling",
					Text:     fmt.Sprintf("%s was stopped at %d of %d records. Allow it for 7 days if it is your own tooling.", label, c.Records, c.Budget),
					Action:   "allow",
					ClientID: c.ID,
					Label:    label,
				})
				break
			}
		}
	}
	return needs
}

// toolingAgents matches the user agents this machine's own agents send. A false
// positive here only offers Allow; it never blocks.
var toolingAgents = regexp.MustCompile(`(?i)\b(opencode|claude|codex|curl|wget)\b`)

func ourTooling(label, ua string) bool {
	return toolingAgents.MatchString(label) || toolingAgents.MatchString(ua)
}

// bundleNewerThanServed reports whether the app's signed Maze bundle on disk is
// a different signature from the one the gateway reports serving. The signature
// is the bundle's identity; the file's mtime says nothing about what the gateway
// loaded, and a re-sign on the same day still changes it.
func bundleNewerThanServed(app store.App, servedSignature string) bool {
	served := strings.TrimSpace(servedSignature)
	if served == "" {
		// No signature served: an honest-only gateway has its own need, and an
		// older gateway that does not report one cannot be compared.
		return false
	}
	path := appMazeBundlePath(app)
	if path == "" {
		return false
	}
	b, err := maze.Load(path)
	if err != nil {
		return false
	}
	return strings.TrimSpace(b.Signature) != served
}

// appMazeBundlePath is the app's signed bundle on disk, or "" when it has none or
// the file does not verify. Package writes the bundle into the image, so only a
// signed one is shipped.
func appMazeBundlePath(app store.App) string {
	path := filepath.Join(filepath.Dir(maze.KeyPath()), "maze", bundleFileName(app.Name, app.ID)+".bundle.json")
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	b, err := maze.Load(path)
	if err != nil {
		return ""
	}
	key, err := maze.LoadOrCreateKey()
	if err != nil {
		return ""
	}
	if err := maze.VerifyBundle(b, key.Public().(ed25519.PublicKey)); err != nil {
		return ""
	}
	return path
}

// relayTarget resolves the app's target and its pinned client, writing the error
// itself when either is missing.
func (a *perimeterAPI) relayTarget(w http.ResponseWriter, r *http.Request) (store.PerimeterTarget, *perimeterClient, bool) {
	app, ok := a.appFromQuery(w, r)
	if !ok {
		return store.PerimeterTarget{}, nil, false
	}
	target, ok := a.targetForApp(r, app)
	if !ok {
		a.writeErr(w, http.StatusBadRequest, errPerimeterNoTarget)
		return store.PerimeterTarget{}, nil, false
	}
	client, err := a.bridge.clientFor(target)
	if err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return store.PerimeterTarget{}, nil, false
	}
	return target, client, true
}

func (a *perimeterAPI) handleClients(w http.ResponseWriter, r *http.Request) {
	_, client, ok := a.relayTarget(w, r)
	if !ok {
		return
	}
	window := strings.TrimSpace(r.URL.Query().Get("window"))
	if window == "" {
		window = "15m"
	}
	all := "0"
	if v := strings.TrimSpace(r.URL.Query().Get("all")); v == "1" || v == "true" {
		all = "1"
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	body, err := client.rawCall(ctx, http.MethodGet, "/clients?window="+url.QueryEscape(window)+"&all="+all, nil)
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, body)
}

func (a *perimeterAPI) handleClient(w http.ResponseWriter, r *http.Request) {
	_, client, ok := a.relayTarget(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		a.writeErr(w, http.StatusBadRequest, errors.New("client id is required"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	body, err := client.rawCall(ctx, http.MethodGet, "/clients/"+url.PathEscape(id), nil)
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, body)
}

func (a *perimeterAPI) handleActivity(w http.ResponseWriter, r *http.Request) {
	_, client, ok := a.relayTarget(w, r)
	if !ok {
		return
	}
	window := strings.TrimSpace(r.URL.Query().Get("window"))
	if window == "" {
		window = "1h"
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	body, err := client.rawCall(ctx, http.MethodGet, "/activity?window="+url.QueryEscape(window), nil)
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, body)
}

// handleAllow relays Allow to the app's gateway, or applies the legacy
// {ip}/{ipHash} form to the local gateway and clears what the store remembered.
func (a *perimeterAPI) handleAllow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		App      int64  `json:"app"`
		ClientID string `json:"clientId"`
		IP       string `json:"ip"`
		IPHash   string `json:"ipHash"`
		Hours    int    `json:"hours"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	if body.App <= 0 && strings.TrimSpace(body.ClientID) == "" && (body.IP != "" || body.IPHash != "") {
		a.allowLegacyAddress(w, r, body.IP, body.IPHash, body.Hours)
		return
	}
	if body.App <= 0 {
		a.writeErr(w, http.StatusBadRequest, errors.New("app is required"))
		return
	}
	app, ok := a.appByID(w, r, body.App)
	if !ok {
		return
	}
	target, ok := a.targetForApp(r, app)
	if !ok {
		a.writeErr(w, http.StatusBadRequest, errPerimeterNoTarget)
		return
	}
	client, err := a.bridge.clientFor(target)
	if err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	payload := map[string]any{"clientId": strings.TrimSpace(body.ClientID)}
	if body.Hours > 0 {
		payload["hours"] = body.Hours
	}
	if body.IP != "" {
		payload["ip"] = body.IP
	}
	if body.IPHash != "" {
		payload["ipHash"] = body.IPHash
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	answer, err := client.rawCall(ctx, http.MethodPost, "/allow", payload)
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, answer)
}

// allowLegacyAddress is the old loopback Allow: the gateway forgets the hash, and
// the store drops the durable attribution rows that a restart would restore.
func (a *perimeterAPI) allowLegacyAddress(w http.ResponseWriter, r *http.Request, ip, ipHash string, hours int) {
	if hours <= 0 {
		hours = 168
	}
	client, err := a.bridge.clientFor(localPerimeterEndpoint())
	if err != nil {
		a.writeErr(w, http.StatusBadGateway, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	answer, err := client.rawCall(ctx, http.MethodPost, "/allow", map[string]any{"ip": ip, "ipHash": ipHash, "hours": hours})
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	var decoded struct {
		IPHash string `json:"ipHash"`
		Until  string `json:"until"`
	}
	_ = json.Unmarshal(answer, &decoded)
	cleared, err := a.st.ClearAttribution(ctx, ip, decoded.IPHash)
	if err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{
		"ipHash":  decoded.IPHash,
		"until":   decoded.Until,
		"cleared": cleared,
	})
}

func (a *perimeterAPI) handleForget(w http.ResponseWriter, r *http.Request) {
	var body struct {
		App      int64  `json:"app"`
		ClientID string `json:"clientId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	if body.App <= 0 {
		a.writeErr(w, http.StatusBadRequest, errors.New("app is required"))
		return
	}
	app, ok := a.appByID(w, r, body.App)
	if !ok {
		return
	}
	target, ok := a.targetForApp(r, app)
	if !ok {
		a.writeErr(w, http.StatusBadRequest, errPerimeterNoTarget)
		return
	}
	client, err := a.bridge.clientFor(target)
	if err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	answer, err := client.rawCall(ctx, http.MethodPost, "/forget", map[string]any{"clientId": strings.TrimSpace(body.ClientID)})
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, answer)
}

func (a *perimeterAPI) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	_, client, ok := a.relayTarget(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	body, err := client.rawCall(ctx, http.MethodGet, "/config", nil)
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, body)
}

func (a *perimeterAPI) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	_, client, ok := a.relayTarget(w, r)
	if !ok {
		return
	}
	var patch json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&patch); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), perimeterAdminTimeout)
	defer cancel()
	body, err := client.rawCall(ctx, http.MethodPut, "/config", patch)
	if err != nil {
		a.writeGatewayError(w, err)
		return
	}
	writeRawJSON(w, body)
}

// handleMarks reads the app gateway's ledger tail: the marks it served, flattened
// for the screen. A remote app reads its synced copy; the local app reads the
// file the local gateway writes.
func (a *perimeterAPI) handleMarks(w http.ResponseWriter, r *http.Request) {
	app, ok := a.appFromQuery(w, r)
	if !ok {
		return
	}
	path := tripwire.LedgerPath()
	if target, found := a.targetForApp(r, app); found && target.Kind == "remote" && target.ID > 0 {
		path = filepath.Join(perimeterLedgerDir(target.ID), "ledger.jsonl")
	}
	marks := ledgerMarks(path, 100)
	a.writeJSON(w, http.StatusOK, perimeterMarksAnswer{Marks: marks})
}

// ledgerMarks reads mark lines from one ledger, newest first, bounded.
func ledgerMarks(path string, limit int) []perimeterMarkRow {
	body, err := os.ReadFile(path)
	if err != nil {
		return []perimeterMarkRow{}
	}
	type markLine struct {
		TS      string `json:"ts"`
		Session string `json:"session"`
		Type    string `json:"type"`
		Mark    string `json:"mark"`
		Canary  string `json:"canary"`
		Served  string `json:"served"`
		Path    string `json:"path"`
		IPHash  string `json:"ip_hash"`
		UA      string `json:"ua"`
	}
	rows := []perimeterMarkRow{}
	for _, raw := range strings.Split(string(body), "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var line markLine
		if json.Unmarshal([]byte(raw), &line) != nil || line.Type != "mark" || line.Session == "" {
			continue
		}
		row := perimeterMarkRow{
			TS: line.TS, Session: line.Session, Canary: line.Canary,
			Served: firstText(line.Served, line.Mark), Path: line.Path,
		}
		if line.IPHash != "" && line.UA != "" {
			row.ClientID = perimeterClientID(line.IPHash, line.UA)
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].TS > rows[j].TS })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

// perimeterClientID is the gateway's grouping identity: sha256(ipHash + NUL + UA)
// truncated to 16 hex characters.
func perimeterClientID(ipHash, ua string) string {
	sum := sha256.Sum256([]byte(ipHash + "\x00" + ua))
	return hex.EncodeToString(sum[:])[:16]
}

// handleStream relays the target's non-request events as SSE, each carrying the
// app it belongs to.
func (a *perimeterAPI) handleStream(w http.ResponseWriter, r *http.Request) {
	app, ok := a.appFromQuery(w, r)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		a.writeErr(w, http.StatusInternalServerError, errors.New("streaming is not supported"))
		return
	}
	ch, unsubscribe := a.bridge.subscribe(app.ID)
	defer unsubscribe()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, ": ok\n\n")
	flusher.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev := <-ch:
			body, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", body); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// handleAlerts reads and writes the desktop alert settings.
func (a *perimeterAPI) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		set, err := a.st.PerimeterAlertSettings(r.Context())
		if err != nil {
			a.writeErr(w, http.StatusInternalServerError, err)
			return
		}
		a.writeJSON(w, http.StatusOK, set)
		return
	}
	var body store.PerimeterAlertSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	if body.QuietStart != "" {
		if _, ok := clockMinutes(body.QuietStart); !ok {
			a.writeErr(w, http.StatusBadRequest, errors.New("quietStart must be HH:MM"))
			return
		}
	}
	if body.QuietEnd != "" {
		if _, ok := clockMinutes(body.QuietEnd); !ok {
			a.writeErr(w, http.StatusBadRequest, errors.New("quietEnd must be HH:MM"))
			return
		}
	}
	if err := a.st.SavePerimeterAlertSettings(r.Context(), body); err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	set, err := a.st.PerimeterAlertSettings(r.Context())
	if err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.writeJSON(w, http.StatusOK, set)
}

// writeRawJSON answers with bytes the gateway produced, unchanged.
func writeRawJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// appWithPerimeter is one app as GET /api/apps returns it: the stored fields plus
// the address Perimeter protects it at and the state of that protection.
type appWithPerimeter struct {
	store.App
	ProtectedURL string `json:"protectedUrl"`
	Perimeter    string `json:"perimeter"` // connected | pending | none
}

// appsView annotates the app list without waiting on any gateway: a target that is
// pending setup or temporarily unreachable must not stall the app screen.
func (b *perimeterBridge) appsView(st *store.Store, apps []store.App) []appWithPerimeter {
	out := make([]appWithPerimeter, 0, len(apps))
	targets, err := st.PerimeterTargets(context.Background())
	byApp := map[int64]store.PerimeterTarget{}
	if err == nil {
		for _, t := range targets {
			byApp[t.AppID] = t // rows are oldest first, so the newest wins
		}
	}
	for _, app := range apps {
		view := appWithPerimeter{App: app, Perimeter: "none"}
		if t, ok := byApp[app.ID]; ok {
			view.ProtectedURL = t.PublicURL
			view.Perimeter = "pending"
			if strings.TrimSpace(t.AdminURL) != "" && isConnected(t) {
				view.Perimeter = "connected"
			}
		}
		if view.Perimeter == "none" {
			if status, ok := b.cachedStatus(app.ID); ok && strings.EqualFold(strings.TrimSpace(status.App), strings.TrimSpace(app.Name)) {
				view.ProtectedURL = status.PublicURL
				b.mu.Lock()
				okLocal := !b.localOK.IsZero() && b.localErr == ""
				b.mu.Unlock()
				if okLocal {
					view.Perimeter = "connected"
				} else {
					view.Perimeter = "pending"
				}
			}
		}
		out = append(out, view)
	}
	return out
}
