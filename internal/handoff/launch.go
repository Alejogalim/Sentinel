package handoff

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// LaunchOptions is one hand-off. CoreBin is the Sentinel binary that serves the
// MCP server; empty means this binary. ReadOnly attaches the server with no
// --write root: the agent can read and store in Sentinel's database, and no tool
// that changes the folder is offered.
type LaunchOptions struct {
	Agent    string
	Model    string
	Folder   string
	Prompt   string
	CoreBin  string
	ReadOnly bool
}

// LaunchResult says where the agent was started. The prompt is not echoed back.
type LaunchResult struct {
	Agent    string
	Model    string
	Folder   string
	Terminal string
}

var (
	ErrUnknownAgent = errors.New("unknown agent")
	ErrBadModel     = errors.New("invalid model name")
	ErrBadFolder    = errors.New("folder is not an existing absolute directory")
	ErrNotInstalled = errors.New("agent is not installed (not on PATH)")
	ErrNoTerminal   = errors.New("no terminal found")
)

// startCmd starts the terminal and lets it run on its own. Tests replace it so
// that no terminal is ever opened.
var startCmd = func(c *exec.Cmd) error {
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}

// Launch writes the hand-off files into a private directory and opens a terminal
// that runs them in the folder. It does not wait for the terminal.
func Launch(opts LaunchOptions) (LaunchResult, error) {
	agent, ok := lookupAgent(opts.Agent)
	if !ok {
		return LaunchResult{}, fmt.Errorf("%w: %q", ErrUnknownAgent, opts.Agent)
	}
	if !ValidModel(opts.Model) {
		return LaunchResult{}, fmt.Errorf("%w: %q", ErrBadModel, opts.Model)
	}
	if !validFolder(opts.Folder) {
		return LaunchResult{}, fmt.Errorf("%w: %q", ErrBadFolder, opts.Folder)
	}
	if _, err := lookPath(agent.bin); err != nil {
		return LaunchResult{}, fmt.Errorf("%w: %s", ErrNotInstalled, agent.bin)
	}
	coreBin := opts.CoreBin
	if coreBin == "" {
		exe, err := os.Executable()
		if err != nil {
			return LaunchResult{}, fmt.Errorf("find sentinel binary: %w", err)
		}
		coreBin = exe
	}
	if !filepath.IsAbs(coreBin) {
		return LaunchResult{}, fmt.Errorf("sentinel binary path must be absolute: %q", coreBin)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return LaunchResult{}, fmt.Errorf("find cache dir: %w", err)
	}

	suffix, err := randHex(4)
	if err != nil {
		return LaunchResult{}, err
	}
	dir := filepath.Join(cache, "sentinel", "handoff", time.Now().UTC().Format("20060102T150405Z")+"-"+suffix)
	scriptName := "run.sh"
	if runtime.GOOS == "darwin" {
		scriptName = "run.command"
	}
	script := filepath.Join(dir, scriptName)
	terminal, argv, ok := terminalCommand(script)
	if !ok {
		return LaunchResult{}, ErrNoTerminal
	}

	dbPath := os.Getenv("SENTINEL_DB")
	promptFile := filepath.Join(dir, "prompt.md")
	mcpFile := filepath.Join(dir, "mcp.json")
	extra, command, mcp, err := agentCommand(agent.id, agentArgs{
		folder: opts.Folder, model: opts.Model, coreBin: coreBin,
		promptFile: promptFile, mcpFile: mcpFile, dbPath: dbPath,
		readOnly: opts.ReadOnly,
	})
	if err != nil {
		return LaunchResult{}, err
	}
	lines := []string{"cd " + shellQuote(opts.Folder) + " || exit 1"}
	if dbPath != "" {
		lines = append(lines, "export SENTINEL_DB="+shellQuote(dbPath))
	}
	lines = append(lines, extra...)
	lines = append(lines, "exec "+strings.Join(command, " "))
	scriptBody := "#!/bin/sh\n# Written by Sentinel for one Fix with agent launch. Safe to delete.\n" + strings.Join(lines, "\n") + "\n"

	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return LaunchResult{}, fmt.Errorf("create handoff dir: %w", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return LaunchResult{}, fmt.Errorf("create handoff dir: %w", err)
	}
	// Mkdir is subject to the umask; the directory is private whatever it was.
	if err := os.Chmod(dir, 0o700); err != nil {
		return LaunchResult{}, fmt.Errorf("lock handoff dir: %w", err)
	}
	if err := os.WriteFile(promptFile, []byte(opts.Prompt), 0o600); err != nil {
		return LaunchResult{}, fmt.Errorf("write prompt: %w", err)
	}
	if mcp != nil {
		if err := os.WriteFile(mcpFile, mcp, 0o600); err != nil {
			return LaunchResult{}, fmt.Errorf("write mcp config: %w", err)
		}
	}
	if err := os.WriteFile(script, []byte(scriptBody), 0o700); err != nil {
		return LaunchResult{}, fmt.Errorf("write launch script: %w", err)
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = opts.Folder
	detach(cmd)
	if err := startCmd(cmd); err != nil {
		_ = os.RemoveAll(dir)
		return LaunchResult{}, fmt.Errorf("open terminal %s: %w", terminal, err)
	}
	return LaunchResult{Agent: agent.id, Model: opts.Model, Folder: opts.Folder, Terminal: terminal}, nil
}

type agentArgs struct {
	folder, model, coreBin, promptFile, mcpFile, dbPath string
	readOnly                                            bool
}

// agentCommand returns the shell lines the agent needs before it starts (extra),
// the command words, and the MCP config file body if the agent reads one. Every
// dynamic value is a shell word made by shellQuote; the prompt is read from its
// file when the script runs, so its bytes never pass through the script text.
func agentCommand(agent string, a agentArgs) (extra, command []string, mcp []byte, err error) {
	promptWord := `"$(cat ` + shellQuote(a.promptFile) + `)"`
	switch agent {
	case "claude":
		command = []string{"claude"}
		if a.model != "" {
			command = append(command, "--model", shellQuote(a.model))
		}
		// --mcp-config takes several values, so the prompt must come before it.
		command = append(command, promptWord, "--mcp-config", shellQuote(a.mcpFile))
		server := map[string]any{"command": a.coreBin, "args": mcpArgs(a.folder, a.readOnly)}
		if a.dbPath != "" {
			server["env"] = map[string]string{"SENTINEL_DB": a.dbPath}
		}
		mcp, err = json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"sentinel": server}}, "", "  ")
		if err != nil {
			return nil, nil, nil, fmt.Errorf("encode mcp config: %w", err)
		}
	case "codex":
		command = []string{"codex"}
		if a.model != "" {
			command = append(command, "-m", shellQuote(a.model))
		}
		command = append(command,
			"-C", shellQuote(a.folder),
			"-c", shellQuote("mcp_servers.sentinel.command="+jsonString(a.coreBin)),
			"-c", shellQuote("mcp_servers.sentinel.args="+jsonString(mcpArgs(a.folder, a.readOnly))),
			promptWord,
		)
	case "opencode":
		// The top-level opencode command has no model flag; the model is a config key.
		cfg := map[string]any{"mcp": map[string]any{"sentinel": map[string]any{
			"type": "local", "command": append([]string{a.coreBin}, mcpArgs(a.folder, a.readOnly)...), "enabled": true,
		}}}
		if a.model != "" {
			cfg["model"] = a.model
		}
		content, err := json.Marshal(cfg)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("encode opencode config: %w", err)
		}
		extra = []string{"export OPENCODE_CONFIG_CONTENT=" + shellQuote(string(content))}
		command = []string{"opencode", "--prompt", promptWord}
	default:
		return nil, nil, nil, fmt.Errorf("%w: %q", ErrUnknownAgent, agent)
	}
	return extra, command, mcp, nil
}

// mcpArgs are the arguments that start the Sentinel MCP server for a folder. A
// read-only hand-off names no --write root, so apply_fix and the build half of
// verify_fix are absent and submit_hardening_plan — which writes only Sentinel's
// database — is the one change the session can make.
func mcpArgs(folder string, readOnly bool) []string {
	if readOnly {
		return []string{"mcp"}
	}
	return []string{"mcp", "--write", folder}
}

func validFolder(p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// shellQuote makes s one literal POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// jsonString encodes v as JSON. For strings and slices of strings that is also
// valid TOML, which is what codex's -c overrides take.
func jsonString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // strings and string slices always encode
	}
	return string(b)
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random name: %w", err)
	}
	return hex.EncodeToString(b), nil
}
