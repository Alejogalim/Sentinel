package dragnet

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopShippedLiftsOnlyTheCompiledBackend(t *testing.T) {
	cases := []struct {
		name string
		kind DesktopKind
		rel  string
		cls  PathClass
		want PathClass
	}{
		{"wails backend is shipped", DesktopWails, "app.go", ClassServer, ClassClient},
		{"wails test stays test", DesktopWails, "app_test.go", ClassTest, ClassTest},
		{"tauri backend is shipped", DesktopTauri, "src-tauri/src/main.rs", ClassServer, ClassClient},
		{"rust outside src-tauri stays server", DesktopTauri, "server/worker.rs", ClassServer, ClassServer},
		{"no shell keeps the server class", DesktopNone, "app.go", ClassServer, ClassServer},
		{"electron main process is already client", DesktopElectron, "src/main.js", ClassClient, ClassClient},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := desktopShipped(tc.kind, tc.rel, tc.cls); got != tc.want {
				t.Fatalf("desktopShipped(%s, %q, %v) = %v, want %v", tc.kind, tc.rel, tc.cls, got, tc.want)
			}
		})
	}
}

func TestDetectDesktopReadsRootMarkers(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  DesktopKind
	}{
		{"wails app", map[string]string{"wails.json": `{"name":"demo"}`}, DesktopWails},
		{"tauri app", map[string]string{"src-tauri/tauri.conf.json": `{}`}, DesktopTauri},
		{"electron app", map[string]string{"package.json": `{"devDependencies":{"electron":"30.0.0"}}`}, DesktopElectron},
		{"web app without electron", map[string]string{"package.json": `{"dependencies":{"react":"18.0.0"}}`}, DesktopNone},
		{"plain folder", map[string]string{"main.go": "package main"}, DesktopNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, body := range tc.files {
				abs := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := detectDesktop(root); got != tc.want {
				t.Fatalf("detectDesktop = %q, want %q", got, tc.want)
			}
		})
	}
}
