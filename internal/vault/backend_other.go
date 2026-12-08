//go:build !darwin

package vault

// keychainExists is the platform-specific "is there a keychain at all" check.
// Everywhere but macOS the read probe is the whole answer: a Secret Service or
// Credential Manager that cannot answer simply returns an error.
func keychainExists() bool { return true }
