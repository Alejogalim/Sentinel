package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/overclock"
)

func TestLicenseRoundTrip(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	exp := time.Now().Add(365 * 24 * time.Hour).Unix()
	claims := overclock.Claims{Email: "a@b.c", Plan: overclock.PlanOverclock, Exp: exp}

	if err := s.SaveLicense(ctx, "ovc1.payload.sig", claims); err != nil {
		t.Fatalf("SaveLicense: %v", err)
	}

	token, got, found, err := s.LoadLicense(ctx)
	if err != nil {
		t.Fatalf("LoadLicense: %v", err)
	}
	if !found {
		t.Fatal("LoadLicense: found = false, want true after saving")
	}
	if token != "ovc1.payload.sig" {
		t.Fatalf("token = %q, want the saved token", token)
	}
	if got != claims {
		t.Fatalf("claims = %+v, want %+v", got, claims)
	}

	if err := s.ClearLicense(ctx); err != nil {
		t.Fatalf("ClearLicense: %v", err)
	}
	if _, _, found, err := s.LoadLicense(ctx); err != nil {
		t.Fatalf("LoadLicense after clear: %v", err)
	} else if found {
		t.Fatal("LoadLicense after clear: found = true, want false")
	}
	// Deactivation is a destination: clearing twice is not an error.
	if err := s.ClearLicense(ctx); err != nil {
		t.Fatalf("second ClearLicense: %v", err)
	}
}

// TestLicenseReactivationReplaces covers the single-licence-per-install rule:
// activating a new token must not leave the old row behind for LoadLicense to
// find, so the table holds exactly one row afterwards.
func TestLicenseReactivationReplaces(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	first := overclock.Claims{Email: "old@b.c", Plan: overclock.PlanOverclock, Exp: time.Now().Add(time.Hour).Unix()}
	second := overclock.Claims{Email: "new@b.c", Plan: overclock.PlanStudent}
	if err := s.SaveLicense(ctx, "ovc1.old.sig", first); err != nil {
		t.Fatalf("SaveLicense first: %v", err)
	}
	if err := s.SaveLicense(ctx, "ovc1.new.sig", second); err != nil {
		t.Fatalf("SaveLicense second: %v", err)
	}

	token, got, found, err := s.LoadLicense(ctx)
	if err != nil {
		t.Fatalf("LoadLicense: %v", err)
	}
	if !found || token != "ovc1.new.sig" {
		t.Fatalf("LoadLicense = %q, found %v; want the second token", token, found)
	}
	if got != second {
		t.Fatalf("claims = %+v, want %+v", got, second)
	}

	var rows int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM licenses`).Scan(&rows); err != nil {
		t.Fatalf("count licences: %v", err)
	}
	if rows != 1 {
		t.Fatalf("licence rows = %d, want 1", rows)
	}
}

func TestSaveLicenseRejectsBadClaims(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	if err := s.SaveLicense(ctx, "  ", overclock.Claims{Plan: overclock.PlanOverclock}); err == nil {
		t.Fatal("SaveLicense with an empty token succeeded, want an error")
	}
	if err := s.SaveLicense(ctx, "ovc1.x.y", overclock.Claims{Plan: "platinum"}); err == nil {
		t.Fatal("SaveLicense with an unknown plan succeeded, want an error")
	}
}
