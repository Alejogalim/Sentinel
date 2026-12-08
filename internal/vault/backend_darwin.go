//go:build darwin

package vault

import (
	"os/exec"
	"strings"
)

// keychainExists reports whether the user has a default keychain. Without one,
// `security add-generic-password` raises the modal "A keychain cannot be found
// to store …" alert, so the question is asked first, read-only.
//
// `security default-keychain` prints the path and exits 0 when a keychain is
// configured. It never prompts and never creates anything.
func keychainExists() bool {
	out, err := exec.Command("/usr/bin/security", "default-keychain", "-d", "user").Output()
	if err != nil {
		return false
	}
	return strings.Trim(strings.TrimSpace(string(out)), `"`) != ""
}
