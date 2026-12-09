package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// A licence typed with a copyright sign, curly quotes and em dashes is saved as
// the ASCII agents can read; a character that has no ASCII form is refused with
// a 422 and a plain sentence, not stored and not silently mangled.
func TestTermsNormaliseAnd422(t *testing.T) {
	srv, st := newCore(t)

	res, payload := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name":    "Tradequote",
		"kind":    "web",
		"url":     "https://tradequote.example.org",
		"license": "© 2026 “Tradequote” — all rights reserved…",
		"contact": "legal@tradequote.example.org",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, want 201 (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	if want := `(c) 2026 "Tradequote" - all rights reserved...`; app.License != want {
		t.Fatalf("stored licence = %q, want %q", app.License, want)
	}

	res, payload = call(t, srv, http.MethodPatch, "/api/apps/"+strconv.FormatInt(app.ID, 10), map[string]any{
		"license": "Café rights reserved",
	})
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("non-ASCII licence status = %d, want 422 (%s)", res.StatusCode, payload)
	}
	if got := errorText(t, payload); !strings.Contains(got, "plain English") {
		t.Errorf("error = %q, want the plain sentence about plain English", got)
	}
	stored, err := st.GetApp(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.License != app.License {
		t.Fatalf("a refused PATCH changed the licence: %q, want %q", stored.License, app.License)
	}

	res, payload = call(t, srv, http.MethodPatch, "/api/apps/"+strconv.FormatInt(app.ID, 10), map[string]any{
		"contact": "‘legal’@tradequote.example.org",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("smart-quote contact status = %d, want 200 (%s)", res.StatusCode, payload)
	}
	stored, err = st.GetApp(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Contact != "'legal'@tradequote.example.org" {
		t.Fatalf("stored contact = %q, want the folded address", stored.Contact)
	}
}
