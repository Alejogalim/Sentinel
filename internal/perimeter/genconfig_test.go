package perimeter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateConfigRoundTrips(t *testing.T) {
	// LoadConfig applies env overrides on top of the file; clear them so the test reads the file alone.
	for _, k := range []string{"PERIMETER_LISTEN", "PERIMETER_UPSTREAM", "PERIMETER_ADMIN", "PERIMETER_MAZE", "PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER"} {
		t.Setenv(k, "")
	}
	out, err := GenerateConfig(GenOpts{
		Upstream:   "http://127.0.0.1:8080",
		MazeBundle: "/tmp/maze/app.bundle.json",
		VouchPub:   "/tmp/vouch.pub.pem",
	})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	if !strings.HasPrefix(string(out), genConfigHeader) {
		t.Fatalf("header missing: %q", out[:min(len(out), 120)])
	}

	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig of generated file: %v", err)
	}
	if cfg.Upstream != "http://127.0.0.1:8080" || cfg.MazeBundle != "/tmp/maze/app.bundle.json" || cfg.VouchPub != "/tmp/vouch.pub.pem" {
		t.Fatalf("round trip gave upstream %q maze %q vouch %q", cfg.Upstream, cfg.MazeBundle, cfg.VouchPub)
	}
	if !cfg.Ladder.Maze || !cfg.Ladder.Tarpit || !cfg.Ladder.DecoyLinks {
		t.Fatalf("ladder not the default: %+v", cfg.Ladder)
	}
}

func TestGenerateConfigEmptyOptsTurnGatesOff(t *testing.T) {
	out, err := GenerateConfig(GenOpts{Upstream: "https://shop.example"})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.MazeBundle != "" || cfg.VouchPub != "" {
		t.Fatalf("maze %q vouch %q, want both empty so the defaults apply", cfg.MazeBundle, cfg.VouchPub)
	}
}

func TestGenerateConfigRejectsBadUpstream(t *testing.T) {
	for _, up := range []string{"", "localhost:8080", "ftp://x.example", "http://", "http://[::1"} {
		if _, err := GenerateConfig(GenOpts{Upstream: up}); err == nil {
			t.Errorf("upstream %q accepted, want an error", up)
		}
	}
}

// The generated file is committed into the user's repo, so it must not carry the
// account's home directory, even when the maze bundle and the vouch key live there.
func TestGenerateConfigKeepsHomeOutOfTheYAML(t *testing.T) {
	for _, k := range []string{"PERIMETER_LISTEN", "PERIMETER_UPSTREAM", "PERIMETER_ADMIN", "PERIMETER_MAZE", "PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER"} {
		t.Setenv(k, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	maze := filepath.Join(home, ".local", "share", "sentinel", "maze", "shop.bundle.json")

	out, err := GenerateConfig(GenOpts{
		Upstream:   "http://127.0.0.1:8080",
		MazeBundle: maze,
		VouchPub:   DefaultVouchPub(),
	})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	if strings.Contains(string(out), home) {
		t.Fatalf("generated YAML carries the home directory:\n%s", out)
	}
	if strings.Contains(string(out), "tripwire") || strings.Contains(string(out), "maze_bundle") || strings.Contains(string(out), "vouch_pub") {
		t.Fatalf("keys under $HOME should be left out, got:\n%s", out)
	}

	// The loader fills the omitted keys with its defaults, which are the same places.
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Tripwire.Ledger != DefaultTripwireLedger() {
		t.Fatalf("ledger = %q, want the default %q", cfg.Tripwire.Ledger, DefaultTripwireLedger())
	}
	if cfg.VouchPub != DefaultVouchPub() {
		t.Fatalf("vouch = %q, want the default %q", cfg.VouchPub, DefaultVouchPub())
	}
	if cfg.Upstream != "http://127.0.0.1:8080" {
		t.Fatalf("upstream = %q", cfg.Upstream)
	}
}

// A vouch key under $HOME that is not the default path cannot be written without the
// account name, and the loader cannot expand "~", so it is refused.
func TestGenerateConfigRefusesAVouchKeyUnderHomeOffTheDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	_, err := GenerateConfig(GenOpts{Upstream: "http://127.0.0.1:8080", VouchPub: filepath.Join(home, "keys", "vouch.pem")})
	if err == nil {
		t.Fatal("a vouch key under $HOME off the default path was accepted")
	}
}

// A path outside $HOME is written as given, so an empty or unrelated value is kept.
func TestGenerateConfigWritesPathsOutsideHomeAsGiven(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	out, err := GenerateConfig(GenOpts{Upstream: "http://127.0.0.1:8080", MazeBundle: "/srv/maze/app.bundle.json"})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	if !strings.Contains(string(out), "/srv/maze/app.bundle.json") {
		t.Fatalf("maze path outside home was dropped:\n%s", out)
	}
	if strings.Contains(string(out), "tripwire") {
		t.Fatalf("tripwire key should always be left out, got:\n%s", out)
	}
}

// An upstream with credentials in its URL is refused, and the error does not repeat them.
func TestGenerateConfigRejectsCredentials(t *testing.T) {
	_, err := GenerateConfig(GenOpts{Upstream: "http://admin:hunter2@127.0.0.1:8080"})
	if err == nil {
		t.Fatal("an upstream with credentials was accepted")
	}
	if !strings.Contains(err.Error(), "must not contain credentials") {
		t.Fatalf("error %q does not name the credentials", err)
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "admin") {
		t.Fatalf("error %q repeats the credentials", err)
	}
}

// A leading "~/" in the three path keys expands to the home directory when the file is loaded.
func TestLoadConfigExpandsATildeToHome(t *testing.T) {
	for _, k := range []string{"PERIMETER_MAZE", "PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER"} {
		t.Setenv(k, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	yaml := "maze_bundle: ~/x/y.bundle.json\nvouch_pub: ~/keys/vouch.pem\ntripwire:\n  ledger: ~/led/ledger.jsonl\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if want := filepath.Join(home, "x/y.bundle.json"); cfg.MazeBundle != want {
		t.Fatalf("maze_bundle = %q, want %q", cfg.MazeBundle, want)
	}
	if want := filepath.Join(home, "keys/vouch.pem"); cfg.VouchPub != want {
		t.Fatalf("vouch_pub = %q, want %q", cfg.VouchPub, want)
	}
	if want := filepath.Join(home, "led/ledger.jsonl"); cfg.Tripwire.Ledger != want {
		t.Fatalf("tripwire.ledger = %q, want %q", cfg.Tripwire.Ledger, want)
	}
}

// A "~" that is not "~/" (alone, or "~user/...") is left as written.
func TestExpandHomeOnlyTouchesTheSlashForm(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, p := range []string{"", "~", "~user/x", "/abs/~/x", "relative/x"} {
		if got := expandHome(p); got != p {
			t.Errorf("expandHome(%q) = %q, want it unchanged", p, got)
		}
	}
}

// A bundle that exists under home is pinned as "~/..." rather than left out, and the file
// still carries no literal home directory.
func TestGenerateConfigPinsAnExistingBundleAsTilde(t *testing.T) {
	for _, k := range []string{"PERIMETER_MAZE", "PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER"} {
		t.Setenv(k, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	bundle := filepath.Join(home, ".local", "share", "sentinel", "maze", "shop.bundle.json")
	if err := os.MkdirAll(filepath.Dir(bundle), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := GenerateConfig(GenOpts{Upstream: "http://127.0.0.1:8080", MazeBundle: bundle})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	if !strings.Contains(string(out), "~/.local/share/sentinel/maze/shop.bundle.json") {
		t.Fatalf("existing bundle not pinned with ~:\n%s", out)
	}
	if strings.Contains(string(out), home) {
		t.Fatalf("generated YAML carries the home directory:\n%s", out)
	}
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.MazeBundle != bundle {
		t.Fatalf("loaded maze_bundle = %q, want %q", cfg.MazeBundle, bundle)
	}
}

// writeGenerated writes out to a temp file and loads it with LoadConfig, with the env
// overrides cleared so the test reads the file alone.
func writeGenerated(t *testing.T, out []byte) Config {
	t.Helper()
	for _, k := range []string{"PERIMETER_LISTEN", "PERIMETER_UPSTREAM", "PERIMETER_ADMIN", "PERIMETER_MAZE", "PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER"} {
		t.Setenv(k, "")
	}
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig of generated file: %v\n%s", err, out)
	}
	return cfg
}

// protect turns the coverage budget on, and the generated file says so in its header.
func TestGenerateConfigTurnsCoverageOnForProtect(t *testing.T) {
	out, err := GenerateConfig(GenOpts{Upstream: "https://shop.example"})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	if !strings.Contains(string(out), "# budget.coverage_per_hour: distinct records all heavy readers together may receive per hour (0 = off).\n") {
		t.Fatalf("coverage header line missing:\n%s", out)
	}
	cfg := writeGenerated(t, out)
	if cfg.Budget.CoveragePerHour != 600 {
		t.Fatalf("coverage_per_hour = %d, want 600", cfg.Budget.CoveragePerHour)
	}
	if cfg.Budget.HeavyReaderRecords != 50 {
		t.Fatalf("heavy_reader_records = %d, want 50", cfg.Budget.HeavyReaderRecords)
	}
}

// An explicit CoveragePerHour in the options is written in place of the protect default.
func TestGenerateConfigHonoursExplicitCoveragePerHour(t *testing.T) {
	out, err := GenerateConfig(GenOpts{Upstream: "https://shop.example", CoveragePerHour: 900})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	if cfg := writeGenerated(t, out); cfg.Budget.CoveragePerHour != 900 {
		t.Fatalf("coverage_per_hour = %d, want 900", cfg.Budget.CoveragePerHour)
	}
}

// Bare installs stay off: DefaultConfig is not changed by the protect default.
func TestDefaultConfigCoverageIsOn(t *testing.T) {
	if got := DefaultConfig().Budget.CoveragePerHour; got != 600 {
		t.Fatalf("DefaultConfig coverage_per_hour = %d, want 600", got)
	}
}
