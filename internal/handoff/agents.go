// Package handoff opens a terminal in an app's source folder and starts a
// coding agent there, preloaded with one Dragnet finding and the Sentinel MCP
// server, so the agent can prove its fix with verify_fix.
package handoff

import (
	"os/exec"
	"regexp"
)

// AgentInfo describes one coding agent Sentinel can start. Installed is whether
// its binary is on PATH; Models are suggestions, the user may type any model.
type AgentInfo struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Installed bool     `json:"installed"`
	Models    []string `json:"models"`
}

type agentSpec struct {
	id, name, bin string
	models        []string
}

// registry is the closed set of agents. Only these ids reach a command line.
var registry = []agentSpec{
	{id: "claude", name: "Claude Code", bin: "claude", models: []string{"sonnet", "opus", "haiku"}},
	{id: "codex", name: "Codex", bin: "codex", models: []string{}},
	{id: "opencode", name: "opencode", bin: "opencode", models: []string{}},
}

// lookPath is exec.LookPath behind a variable, so tests can say which binaries exist.
var lookPath = exec.LookPath

// Agents lists the supported agents in a fixed order, with whether each is installed.
func Agents() []AgentInfo {
	out := make([]AgentInfo, 0, len(registry))
	for _, a := range registry {
		_, err := lookPath(a.bin)
		out = append(out, AgentInfo{
			ID: a.id, Name: a.name, Installed: err == nil,
			Models: append([]string{}, a.models...),
		})
	}
	return out
}

// KnownAgent reports whether id is one of the supported agents.
func KnownAgent(id string) bool {
	_, ok := lookupAgent(id)
	return ok
}

func lookupAgent(id string) (agentSpec, bool) {
	for _, a := range registry {
		if a.id == id {
			return a, true
		}
	}
	return agentSpec{}, false
}

var modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$`)

// ValidModel reports whether m is safe to pass to an agent: a short name made of
// letters, digits and ._:/@-. The empty model means the agent's own default.
func ValidModel(m string) bool {
	return m == "" || modelRe.MatchString(m)
}
