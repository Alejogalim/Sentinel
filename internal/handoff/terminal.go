package handoff

import (
	"os"
	"runtime"
	"strings"
)

// terminal is a Linux terminal emulator and the arguments that precede the command it runs.
type terminal struct {
	name, bin string
	before    []string
}

var linuxTerminals = []terminal{
	{"xdg-terminal-exec", "xdg-terminal-exec", nil},
	{"foot", "foot", nil},
	{"alacritty", "alacritty", []string{"-e"}},
	{"kitty", "kitty", nil},
	{"ghostty", "ghostty", []string{"-e"}},
	{"gnome-terminal", "gnome-terminal", []string{"--"}},
	{"konsole", "konsole", []string{"-e"}},
	{"x-terminal-emulator", "x-terminal-emulator", []string{"-e"}},
}

// FindTerminal names the terminal a launch would open, and whether there is one.
func FindTerminal() (string, bool) {
	name, _, ok := terminalCommand("run.sh")
	return name, ok
}

// terminalCommand picks the terminal and returns the argv that runs script in it.
// SENTINEL_TERMINAL wins when its program exists; otherwise the first installed
// terminal of the platform list. The script is run by bash as the last argument.
func terminalCommand(script string) (name string, argv []string, ok bool) {
	if env := strings.Fields(os.Getenv("SENTINEL_TERMINAL")); len(env) > 0 {
		if _, err := lookPath(env[0]); err == nil {
			return env[0], append(append([]string{}, env...), "bash", script), true
		}
	}
	if runtime.GOOS == "darwin" {
		return "Terminal", []string{"open", "-a", "Terminal", script}, true
	}
	for _, t := range linuxTerminals {
		if _, err := lookPath(t.bin); err == nil {
			return t.name, append(append([]string{t.bin}, t.before...), "bash", script), true
		}
	}
	return "", nil, false
}
