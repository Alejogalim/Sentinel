package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Alejogalim/sentinel/internal/perimeter"
)

func TestApplyDataDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SENTINEL_DB", "")
	t.Setenv("PERIMETER_SECRET_FILE", "")
	applyDataDir(perimeter.Config{DataDir: dir})
	if got := os.Getenv("SENTINEL_DB"); got != filepath.Join(dir, "sentinel.db") {
		t.Fatalf("SENTINEL_DB = %q, want the data_dir store", got)
	}
	if got := os.Getenv("PERIMETER_SECRET_FILE"); got != filepath.Join(dir, "secret") {
		t.Fatalf("PERIMETER_SECRET_FILE = %q, want the data_dir key file", got)
	}

	// The environment still wins when the operator pinned a path.
	pinnedDB := filepath.Join(t.TempDir(), "pinned.db")
	pinnedSecret := filepath.Join(t.TempDir(), "pinned.key")
	t.Setenv("SENTINEL_DB", pinnedDB)
	t.Setenv("PERIMETER_SECRET_FILE", pinnedSecret)
	applyDataDir(perimeter.Config{DataDir: dir})
	if got := os.Getenv("SENTINEL_DB"); got != pinnedDB {
		t.Fatalf("SENTINEL_DB = %q, want the pinned path", got)
	}
	if got := os.Getenv("PERIMETER_SECRET_FILE"); got != pinnedSecret {
		t.Fatalf("PERIMETER_SECRET_FILE = %q, want the pinned path", got)
	}

	// No data_dir leaves both untouched.
	t.Setenv("SENTINEL_DB", "")
	t.Setenv("PERIMETER_SECRET_FILE", "")
	applyDataDir(perimeter.Config{})
	if got := os.Getenv("SENTINEL_DB"); got != "" {
		t.Fatalf("SENTINEL_DB = %q, want it untouched", got)
	}
	if got := os.Getenv("PERIMETER_SECRET_FILE"); got != "" {
		t.Fatalf("PERIMETER_SECRET_FILE = %q, want it untouched", got)
	}
}

func TestAdminLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:7701", "127.0.0.2:7701", "[::1]:7701", "localhost:7701"} {
		if !adminLoopback(addr) {
			t.Fatalf("adminLoopback(%q) = false, want loopback", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:7701", ":7701", "10.0.0.5:7701", "quotes.example.com:7701", "[::]:7701"} {
		if adminLoopback(addr) {
			t.Fatalf("adminLoopback(%q) = true, want not loopback", addr)
		}
	}
}
