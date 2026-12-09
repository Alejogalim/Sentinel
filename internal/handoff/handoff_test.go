package handoff

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
)

// stubLookPath makes exactly the named binaries count as installed.
func stubLookPath(t *testing.T, found ...string) {
	t.Helper()
	prev := lookPath
	t.Cleanup(func() { lookPath = prev })
	lookPath = func(name string) (string, error) {
		if slices.Contains(found, name) {
			return "/fake/bin/" + name, nil
		}
		return "", exec.ErrNotFound
	}
}

// setup isolates the cache and home dirs, installs the found binaries plus a
// fake terminal, and captures the commands Launch would start instead of running them.
func setup(t *testing.T, found ...string) (cache string, started *[]*exec.Cmd) {
	t.Helper()
	cache = t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SENTINEL_DB", "")
	t.Setenv("SENTINEL_TERMINAL", "faketerm")
	stubLookPath(t, append(found, "faketerm")...)
	var cmds []*exec.Cmd
	prev := startCmd
	t.Cleanup(func() { startCmd = prev })
	startCmd = func(c *exec.Cmd) error {
		cmds = append(cmds, c)
		return nil
	}
	return cache, &cmds
}

func testFinding() dragnet.Finding {
	return dragnet.Finding{
		ID:       "F-001",
		Severity: "high",
		Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/prompt.ts", Line: 12},
		Evidence: "system: you are ``` nasty",
		Why:      "The system prompt ships in the bundle.",
		Fix:      "Move the prompt to the server.",
	}
}

func TestBuildPromptReportsFindingInOrder(t *testing.T) {
	f := testFinding()
	p := BuildPrompt(PromptInput{AppID: 7, AppName: "Trade", Folder: "/work/trade", Finding: f})
	order := []string{
		"# Fix a Sentinel finding: " + fixplan.DragnetTitle(f),
		"Folder: /work/trade",
		"Finding: F-001",
		"## What Sentinel found",
		"Location: src/prompt.ts:12",
		"Why it matters: The system prompt",
		"````text\nsystem: you are ``` nasty\n````",
		"## Sentinel's suggested direction\nMove the prompt to the server.",
		"## Rules",
		"verify_fix` with appId 7 and itemId \"" + fixplan.DragnetItemID(f) + "\"",
		"`closed`",
		"`still_open`",
		"Rescan",
		"`dismiss_finding` with appId 7, itemId \"" + fixplan.DragnetItemID(f) + "\"",
	}
	pos := 0
	for _, s := range order {
		i := strings.Index(p[pos:], s)
		if i < 0 {
			t.Fatalf("prompt lacks %q after offset %d:\n%s", s, pos, p)
		}
		pos += i + len(s)
	}
	if n := strings.Count(p, "\n"); n > 60 {
		t.Errorf("prompt is %d lines, want at most 60", n)
	}
}

func TestAgentsListsInstalledWithModels(t *testing.T) {
	stubLookPath(t, "codex")
	want := []AgentInfo{
		{ID: "claude", Name: "Claude Code", Installed: false, Models: []string{"sonnet", "opus", "haiku"}},
		{ID: "codex", Name: "Codex", Installed: true, Models: []string{}},
		{ID: "opencode", Name: "opencode", Installed: false, Models: []string{}},
	}
	if got := Agents(); !reflect.DeepEqual(got, want) {
		t.Errorf("Agents() = %+v, want %+v", got, want)
	}
}

func TestValidModel(t *testing.T) {
	long := "a" + strings.Repeat("b", 99)
	cases := map[string]bool{
		"":              true,
		"sonnet":        true,
		"gpt-5.1-codex": true,
		"anthropic/claude-sonnet-4-5@latest:beta": true,
		long:       true,
		long + "b": false,
		"-x":       false,
		".x":       false,
		"a b":      false,
		"a;rm -rf": false,
		"a'b":      false,
		"a\nb":     false,
	}
	for m, want := range cases {
		if got := ValidModel(m); got != want {
			t.Errorf("ValidModel(%q) = %v, want %v", m, got, want)
		}
	}
}

func TestFindTerminalPrefersEnvThenFirstInstalled(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS always uses Terminal.app")
	}
	setup(t, "kitty", "foot")
	t.Setenv("SENTINEL_TERMINAL", "")
	if name, ok := FindTerminal(); !ok || name != "foot" {
		t.Errorf("FindTerminal() = %q, %v; want foot, true", name, ok)
	}
	t.Setenv("SENTINEL_TERMINAL", "kitty")
	if name, ok := FindTerminal(); !ok || name != "kitty" {
		t.Errorf("with SENTINEL_TERMINAL=kitty: %q, %v; want kitty, true", name, ok)
	}
	t.Setenv("SENTINEL_TERMINAL", "not-installed")
	if name, ok := FindTerminal(); !ok || name != "foot" {
		t.Errorf("with uninstalled SENTINEL_TERMINAL: %q, %v; want foot, true", name, ok)
	}
}

// writeFake installs a POSIX shell stand-in for an agent CLI. It stores each of
// its arguments in $FAKE_OUT/<n>, so the test can read the exact bytes it got.
func writeFake(t *testing.T, path string) {
	t.Helper()
	script := "#!/bin/sh\ni=0\nfor a in \"$@\"; do\n  i=$((i+1))\n  printf '%s' \"$a\" > \"$FAKE_OUT/$i\"\ndone\nprintf '%s' \"$i\" > \"$FAKE_OUT/count\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func readArgs(t *testing.T, dir string) []string {
	t.Helper()
	count, err := os.ReadFile(filepath.Join(dir, "count"))
	if err != nil {
		t.Fatalf("agent was not run: %v", err)
	}
	n, err := strconv.Atoi(string(count))
	if err != nil {
		t.Fatal(err)
	}
	args := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		b, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)))
		if err != nil {
			t.Fatal(err)
		}
		args = append(args, string(b))
	}
	return args
}

// TestLaunchPassesPromptVerbatim runs the generated script with fake agent CLIs
// and a prompt full of shell syntax. The prompt must reach the agent unchanged
// and must not run.
func TestLaunchPassesPromptVerbatim(t *testing.T) {
	for _, agent := range []string{"claude", "codex", "opencode"} {
		t.Run(agent, func(t *testing.T) {
			_, started := setup(t, agent)
			folder := t.TempDir()
			marker := filepath.Join(t.TempDir(), "pwned")
			prompt := "Fix $(touch " + marker + ") `touch " + marker + "` 'quoted' \"double\" \\ \n  indented; touch " + marker + "\n# end"
			if _, err := Launch(LaunchOptions{Agent: agent, Model: "m1", Folder: folder, Prompt: prompt, CoreBin: "/opt/sentinel/sentinel-vantage"}); err != nil {
				t.Fatal(err)
			}
			if len(*started) != 1 {
				t.Fatalf("started %d commands, want 1", len(*started))
			}
			cmds := *started
			script := cmds[0].Args[len(cmds[0].Args)-1]

			fakeBin := t.TempDir()
			writeFake(t, filepath.Join(fakeBin, agent))
			out := t.TempDir()
			run := exec.Command("sh", script)
			run.Env = append(os.Environ(), "PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_OUT="+out)
			if b, err := run.CombinedOutput(); err != nil {
				t.Fatalf("run script: %v\n%s", err, b)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("prompt text was executed as shell")
			}
			if args := readArgs(t, out); !slices.Contains(args, prompt) {
				t.Errorf("agent did not get the prompt byte-for-byte; args = %q", args)
			}
		})
	}
}

func TestLaunchWritesPrivateFilesAndStartsTerminal(t *testing.T) {
	cases := []struct {
		agent, model string
		script       []string // substrings the run script must contain
	}{
		{"claude", "sonnet", []string{"exec claude --model 'sonnet' \"$(cat '", "\" --mcp-config '"}},
		{"codex", "gpt-5", []string{"exec codex -m 'gpt-5' -C '", "-c 'mcp_servers.sentinel.command=\"/opt/sentinel/sentinel-vantage\"'", "-c 'mcp_servers.sentinel.args=[\"mcp\",\"--write\",", "\"$(cat '"}},
		{"opencode", "anthropic/x", []string{"export OPENCODE_CONFIG_CONTENT='{", "\"model\":\"anthropic/x\"", "exec opencode --prompt \"$(cat '"}},
	}
	for _, tc := range cases {
		t.Run(tc.agent, func(t *testing.T) {
			cache, started := setup(t, tc.agent)
			folder := t.TempDir()
			res, err := Launch(LaunchOptions{Agent: tc.agent, Model: tc.model, Folder: folder, Prompt: "hello", CoreBin: "/opt/sentinel/sentinel-vantage"})
			if err != nil {
				t.Fatal(err)
			}
			if res.Terminal != "faketerm" || res.Folder != folder || res.Model != tc.model || res.Agent != tc.agent {
				t.Errorf("result = %+v", res)
			}
			cmd := (*started)[0]
			if want := []string{"faketerm", "bash"}; !slices.Equal(cmd.Args[:2], want) {
				t.Errorf("terminal argv = %q", cmd.Args)
			}
			if cmd.Dir != folder {
				t.Errorf("terminal dir = %q, want %q", cmd.Dir, folder)
			}
			script := cmd.Args[len(cmd.Args)-1]
			dir := filepath.Dir(script)
			if !strings.HasPrefix(dir, filepath.Join(cache, "sentinel", "handoff")+string(os.PathSeparator)) {
				t.Fatalf("handoff dir %q is outside the cache", dir)
			}
			body, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.script {
				if !strings.Contains(string(body), s) {
					t.Errorf("run script lacks %q:\n%s", s, body)
				}
			}
			if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
				t.Errorf("dir mode = %v", info.Mode().Perm())
			}
			if info, _ := os.Stat(script); info.Mode().Perm() != 0o700 {
				t.Errorf("script mode = %v", info.Mode().Perm())
			}
			if info, _ := os.Stat(filepath.Join(dir, "prompt.md")); info.Mode().Perm() != 0o600 {
				t.Errorf("prompt mode = %v", info.Mode().Perm())
			}
			if tc.agent == "claude" {
				mcp, err := os.ReadFile(filepath.Join(dir, "mcp.json"))
				if err != nil {
					t.Fatal(err)
				}
				for _, s := range []string{`"command": "/opt/sentinel/sentinel-vantage"`, `"mcp",`, folder} {
					if !strings.Contains(string(mcp), s) {
						t.Errorf("mcp.json lacks %q:\n%s", s, mcp)
					}
				}
			}
		})
	}
}

// TestLaunchReadOnlyAttachesNoWriteRoot: an analysis hand-off is read-only, so
// every agent's MCP command starts the server with no --write folder, and no
// file the hand-off wrote names one.
func TestLaunchReadOnlyAttachesNoWriteRoot(t *testing.T) {
	for _, agent := range []string{"claude", "codex", "opencode"} {
		t.Run(agent, func(t *testing.T) {
			_, started := setup(t, agent)
			folder := t.TempDir()
			if _, err := Launch(LaunchOptions{
				Agent: agent, Model: "m1", Folder: folder, Prompt: "p",
				CoreBin: "/opt/sentinel/sentinel-vantage", ReadOnly: true,
			}); err != nil {
				t.Fatal(err)
			}
			cmds := *started
			if len(cmds) != 1 {
				t.Fatalf("started %d commands, want 1", len(cmds))
			}
			script := cmds[0].Args[len(cmds[0].Args)-1]
			dir := filepath.Dir(script)
			body, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			switch agent {
			case "claude":
				raw, err := os.ReadFile(filepath.Join(dir, "mcp.json"))
				if err != nil {
					t.Fatal(err)
				}
				var cfg struct {
					MCPServers map[string]struct {
						Command string   `json:"command"`
						Args    []string `json:"args"`
					} `json:"mcpServers"`
				}
				if err := json.Unmarshal(raw, &cfg); err != nil {
					t.Fatalf("mcp.json: %v\n%s", err, raw)
				}
				if got := cfg.MCPServers["sentinel"].Args; !slices.Equal(got, []string{"mcp"}) {
					t.Errorf("claude MCP args = %q, want [mcp]", got)
				}
			case "codex":
				if !strings.Contains(string(body), `mcp_servers.sentinel.args=["mcp"]`) {
					t.Errorf("codex script has no read-only MCP args:\n%s", body)
				}
			case "opencode":
				if !strings.Contains(string(body), `"command":["/opt/sentinel/sentinel-vantage","mcp"]`) {
					t.Errorf("opencode config has no read-only MCP command:\n%s", body)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(b), "--write") {
					t.Errorf("%s names a write root:\n%s", e.Name(), b)
				}
				if strings.Contains(string(b), folder) && e.Name() != "run.sh" && e.Name() != "run.command" {
					t.Errorf("%s names the folder's write root:\n%s", e.Name(), b)
				}
			}
		})
	}
}

func TestLaunchErrorsStartNothing(t *testing.T) {
	cases := []struct {
		name       string
		found      []string
		noTerminal bool
		mod        func(t *testing.T, o *LaunchOptions)
		want       error
	}{
		{name: "unknown agent", found: []string{"claude"}, mod: func(_ *testing.T, o *LaunchOptions) { o.Agent = "vim" }, want: ErrUnknownAgent},
		{name: "bad model", found: []string{"claude"}, mod: func(_ *testing.T, o *LaunchOptions) { o.Model = "x y" }, want: ErrBadModel},
		{name: "relative folder", found: []string{"claude"}, mod: func(_ *testing.T, o *LaunchOptions) { o.Folder = "relative" }, want: ErrBadFolder},
		{name: "missing folder", found: []string{"claude"}, mod: func(t *testing.T, o *LaunchOptions) { o.Folder = filepath.Join(t.TempDir(), "gone") }, want: ErrBadFolder},
		{name: "agent not installed", found: nil, want: ErrNotInstalled},
		{name: "no terminal", found: []string{"claude"}, noTerminal: true, want: ErrNoTerminal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.noTerminal && runtime.GOOS == "darwin" {
				t.Skip("macOS always has Terminal.app")
			}
			cache, started := setup(t, tc.found...)
			if tc.noTerminal {
				t.Setenv("SENTINEL_TERMINAL", "")
			}
			opts := LaunchOptions{Agent: "claude", Model: "sonnet", Folder: t.TempDir(), Prompt: "p", CoreBin: "/opt/sentinel/sentinel-vantage"}
			if tc.mod != nil {
				tc.mod(t, &opts)
			}
			if _, err := Launch(opts); !errors.Is(err, tc.want) {
				t.Fatalf("Launch error = %v, want %v", err, tc.want)
			}
			if len(*started) != 0 {
				t.Error("a terminal was started")
			}
			if _, err := os.Stat(filepath.Join(cache, "sentinel")); !os.IsNotExist(err) {
				t.Errorf("handoff files were written: %v", err)
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"plain":    "'plain'",
		"it's":     `'it'\''s'`,
		"$(id)":    "'$(id)'",
		"a\nb `c`": "'a\nb `c`'",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
