package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/notice"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Lineup's act half: who hosts the suspect, which channels can carry a notice,
// the user's notice details, and the drafts. A draft is a stored document the
// user reviews and sends; nothing on this route can send one.

// lineupProfile is the API shape of the notice profile.
type lineupProfile struct {
	Name      string `json:"name"`
	Email     string `json:"email"`
	Address   string `json:"address"`
	Phone     string `json:"phone"`
	Company   string `json:"company"`
	Signature string `json:"signature"`
}

// lineupDraftAnswer is one compiled notice: the draft plus the fields that are
// still empty, so the screen can link each one to Settings.
type lineupDraftAnswer struct {
	ID      int64            `json:"id,omitempty"`
	Draft   notice.Draft     `json:"draft"`
	Missing []notice.Missing `json:"missing"`
}

// registerLineupNoticeRoutes serves host detection, channels, the profile, the
// notice drafts and the signed pack.
func registerLineupNoticeRoutes(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("GET /api/lineup/host", func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimSpace(r.URL.Query().Get("url"))
		if raw == "" {
			writeError(w, http.StatusBadRequest, errors.New("url is required"))
			return
		}
		host, err := notice.DetectHost(r.Context(), raw)
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, host)
	})

	mux.HandleFunc("GET /api/lineup/channels", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, notice.Channels())
	})

	mux.HandleFunc("GET /api/lineup/profile", func(w http.ResponseWriter, r *http.Request) {
		p, err := st.GetLineupProfile(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, lineupProfileView(p))
	})

	mux.HandleFunc("PUT /api/lineup/profile", func(w http.ResponseWriter, r *http.Request) {
		var body lineupProfile
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		p := store.LineupProfile{
			Name: strings.TrimSpace(body.Name), Email: strings.TrimSpace(body.Email),
			Address: strings.TrimSpace(body.Address), Phone: strings.TrimSpace(body.Phone),
			Company: strings.TrimSpace(body.Company), Signature: strings.TrimSpace(body.Signature),
		}
		// The email is optional, but a mistyped one is not: an address with no @
		// is a field the user would find only after sending.
		if p.Email != "" && (!strings.Contains(p.Email, "@") || strings.HasPrefix(p.Email, "@") || strings.HasSuffix(p.Email, "@")) {
			writeError(w, http.StatusBadRequest, errors.New("the email address is not complete"))
			return
		}
		if err := st.SaveLineupProfile(r.Context(), p); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, lineupProfileView(p))
	})

	mux.HandleFunc("POST /api/lineup/notice", func(w http.ResponseWriter, r *http.Request) {
		if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil {
			if !writeLineupLocked(w, err) {
				writeError(w, http.StatusInternalServerError, err)
			}
			return
		}
		var body struct {
			CaseID   int64  `json:"caseId"`
			ReportID int64  `json:"reportId"`
			Channel  string `json:"channel"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		cs, err := st.GetLineupCase(r.Context(), body.CaseID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		rep, err := loadLineupReport(r.Context(), st, body.ReportID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if rep.CaseID != cs.ID {
			writeError(w, http.StatusBadRequest, errors.New("that comparison is not this case's; compare the case again"))
			return
		}
		ch, ok := notice.Lookup(strings.TrimSpace(body.Channel))
		if !ok {
			writeError(w, http.StatusBadRequest, errors.New("unknown channel; read the channel list first"))
			return
		}
		app, err := st.GetApp(r.Context(), cs.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		profile, err := st.GetLineupProfile(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		// The host is what the comparison already detected and stored. A channel
		// that must name the abuse desk (host_abuse) is the one case where the
		// draft needs the network: the address it sends to is part of the letter,
		// and guessing it would be worse than a bounded lookup.
		host := notice.Host{Provider: cs.Host}
		if channelNeedsHost(ch) {
			if raw := caseSuspectURL(cs, rep); raw != "" {
				hctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				if detected, derr := notice.DetectHost(hctx, raw); derr == nil {
					host = detected
					if cs.Host == "" && detected.Provider != "" {
						provider := detected.Provider
						_, _ = st.UpdateLineupCase(context.WithoutCancel(r.Context()), cs.ID, store.LineupCasePatch{Host: &provider})
					}
				}
				cancel()
			}
		}

		draft, missing, err := notice.Compile(ch, notice.Input{
			Profile:       noticeProfileOf(profile),
			Case:          noticeCaseOf(cs, rep, host),
			Report:        rep,
			OriginalURL:   strings.TrimSpace(app.URL),
			WitnessDigest: lineup.ContemporaneousWitness(r.Context(), rep, st),
		})
		if err != nil {
			var notEnough *notice.NotEnoughError
			if errors.As(err, &notEnough) {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error": notEnough.Error(),
					"next":  notEnough.Next,
				})
				return
			}
			writeError(w, appErrorStatus(err), err)
			return
		}
		if missing == nil {
			missing = []notice.Missing{}
		}
		id, err := st.SaveLineupNotice(r.Context(), store.LineupNotice{
			CaseID: cs.ID, ReportID: rep.ID, Channel: ch.ID,
			Recipient: draft.Recipient, Subject: draft.Subject, Body: draft.Body,
			Created: time.Now().UTC(),
		})
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		// A draft is not sent, but a case with a draft is not untouched either.
		if cs.Status == lineupStatusOpen {
			status := lineupStatusNoticeReady
			if _, err := st.UpdateLineupCase(r.Context(), cs.ID, store.LineupCasePatch{Status: &status}); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
		}
		writeJSON(w, http.StatusOK, lineupDraftAnswer{ID: id, Draft: draft, Missing: missing})
	})

	mux.HandleFunc("PATCH /api/lineup/notice/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil {
			if !writeLineupLocked(w, err) {
				writeError(w, http.StatusInternalServerError, err)
			}
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the notice id is a number"))
			return
		}
		var body struct {
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if strings.TrimSpace(body.Body) == "" {
			writeError(w, http.StatusBadRequest, errors.New("a notice body cannot be empty"))
			return
		}
		n, err := st.GetLineupNotice(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		cs, err := st.GetLineupCase(r.Context(), n.CaseID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if n.ReportID == 0 {
			writeError(w, http.StatusConflict, errors.New("this draft has no comparison behind it; draft it again"))
			return
		}
		rep, err := loadLineupReport(r.Context(), st, n.ReportID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		ch, ok := notice.Lookup(n.Channel)
		if !ok {
			writeError(w, http.StatusBadRequest, errors.New("unknown channel; read the channel list first"))
			return
		}
		// The text the user edited is what gets saved and what a later export
		// carries; the draft's recipient and channel do not change.
		saved, err := st.UpdateLineupNotice(r.Context(), id, body.Subject, body.Body)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		draft, missing := lineupMissingForNotice(r.Context(), st, cs, rep, ch, saved.Body)
		draft.Channel = ch.ID
		draft.Recipient = saved.Recipient
		draft.Subject = saved.Subject
		draft.Body = saved.Body
		writeJSON(w, http.StatusOK, lineupDraftAnswer{ID: id, Draft: draft, Missing: missing})
	})

	mux.HandleFunc("POST /api/lineup/notice/{id}/sent", func(w http.ResponseWriter, r *http.Request) {
		if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil {
			if !writeLineupLocked(w, err) {
				writeError(w, http.StatusInternalServerError, err)
			}
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the notice id is a number"))
			return
		}
		// The user may send the letter from the same dialog that edits it, so any
		// text carried here is saved before the notice is marked sent: the pack
		// must carry what was actually sent, not the first draft.
		var body struct {
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if r.Body != nil {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
				writeError(w, http.StatusBadRequest, err)
				return
			}
		}
		if strings.TrimSpace(body.Body) != "" {
			if _, err := st.UpdateLineupNotice(r.Context(), id, body.Subject, body.Body); err != nil {
				writeError(w, appErrorStatus(err), err)
				return
			}
		}
		// The store marks the notice and moves an open case to notice_sent; a
		// case the user already resolved or dismissed keeps its status.
		caseID, err := st.MarkLineupNoticeSent(r.Context(), id, time.Now().UTC())
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "caseId": caseID, "sent": true})
	})

	mux.HandleFunc("GET /api/lineup/export", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		rep, err := loadLineupReport(r.Context(), st, id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		opts := lineup.ExportOptions{Ctx: r.Context(), Store: st}
		if rep.CaseID > 0 {
			notices, err := st.ListLineupNotices(r.Context(), rep.CaseID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			opts.Notices = lineupDraftedNotices(notices)
		}
		pack, err := lineup.Export(rep, opts)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("lineup-evidence-%d.zip", id)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pack)
	})
}

// lineupProfileView maps a stored profile to the API shape.
func lineupProfileView(p store.LineupProfile) lineupProfile {
	return lineupProfile{Name: p.Name, Email: p.Email, Address: p.Address, Phone: p.Phone, Company: p.Company, Signature: p.Signature}
}

// noticeProfileOf maps the stored profile onto the notice package's own type, so
// notices do not depend on the store.
func noticeProfileOf(p store.LineupProfile) notice.Profile {
	return notice.Profile{Name: p.Name, Email: p.Email, Address: p.Address, Phone: p.Phone, Company: p.Company, Signature: p.Signature}
}

// noticeCaseOf maps a case and its newest report onto the notice package's case.
func noticeCaseOf(cs store.LineupCase, rep lineup.Report, host notice.Host) notice.Case {
	c := notice.Case{
		Title:       cs.Title,
		SuspectURL:  firstNonEmpty(cs.SuspectURL, rep.Suspect.URL),
		SuspectRoot: firstNonEmpty(cs.SuspectRoot, rep.Suspect.Root),
		RepoURL:     firstNonEmpty(cs.RepoURL, rep.Suspect.Repo),
		Commit:      rep.Suspect.Commit,
		Host:        firstNonEmpty(host.Provider, cs.Host),
	}
	if host.AbuseContact != "" {
		c.AbuseContact = host.AbuseContact
	}
	return c
}

// channelNeedsHost reports whether a channel's letter needs the host's own name
// or abuse address: only then is a lookup part of drafting.
func channelNeedsHost(ch notice.Channel) bool {
	for _, f := range ch.Fields {
		if f.Key == notice.FieldHost || f.Key == notice.FieldAbuseContact {
			return true
		}
	}
	return false
}

// caseSuspectURL is the address a host lookup uses: the case's own, else the
// report's.
func caseSuspectURL(cs store.LineupCase, rep lineup.Report) string {
	return firstNonEmpty(strings.TrimSpace(cs.SuspectURL), strings.TrimSpace(rep.Suspect.URL))
}

// lineupDraftedNotices maps stored notices to the pack's own draft type, so the
// pack carries the notices the user already has and drafts none of its own.
func lineupDraftedNotices(notices []store.LineupNotice) []lineup.DraftedNotice {
	out := make([]lineup.DraftedNotice, 0, len(notices))
	for _, n := range notices {
		out = append(out, lineup.DraftedNotice{
			Channel: n.Channel, Recipient: n.Recipient, Subject: n.Subject, Body: n.Body,
		})
	}
	return out
}

// lineupMissingForNotice recomputes what an edited draft still lacks: the
// required profile and case fields of its channel, plus every bracketed
// placeholder the user left in the body. It re-renders only to reuse the
// channel's own field list; the returned draft's text is the saved text.
func lineupMissingForNotice(ctx context.Context, st *store.Store, cs store.LineupCase, rep lineup.Report, ch notice.Channel, body string) (notice.Draft, []notice.Missing) {
	profile, err := st.GetLineupProfile(ctx)
	if err != nil {
		profile = store.LineupProfile{}
	}
	app, err := st.GetApp(ctx, cs.AppID)
	if err != nil {
		app = store.App{}
	}
	draft, missing, err := notice.Compile(ch, notice.Input{
		Profile:       noticeProfileOf(profile),
		Case:          noticeCaseOf(cs, rep, notice.Host{Provider: cs.Host}),
		Report:        rep,
		OriginalURL:   strings.TrimSpace(app.URL),
		WitnessDigest: lineup.ContemporaneousWitness(ctx, rep, st),
	})
	if err != nil {
		// The draft exists, so its comparison passed preflight when it was
		// written. A failed recompute must not cost the user their edit.
		draft, missing = notice.Draft{}, nil
	}
	if missing == nil {
		missing = []notice.Missing{}
	}
	for _, ph := range noticePlaceholders(body) {
		missing = append(missing, notice.Missing{
			Key:   "draft.placeholder:" + ph,
			Label: "Replace " + ph + " in the draft with the real value",
		})
	}
	return draft, missing
}

// noticePlaceholderRE finds a bracketed blank a renderer leaves when it has no
// value, such as [date] or [the commit compared].
var noticePlaceholderRE = regexp.MustCompile(`\[[^\]\n]{1,120}\]`)

// noticePlaceholders lists the distinct bracketed blanks in body, in the order
// they appear.
func noticePlaceholders(body string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, ph := range noticePlaceholderRE.FindAllString(body, -1) {
		if !seen[ph] {
			seen[ph] = true
			out = append(out, ph)
		}
	}
	return out
}
