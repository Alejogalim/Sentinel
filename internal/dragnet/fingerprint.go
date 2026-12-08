package dragnet

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint identifies a Dragnet finding across scans: the same leak in the
// same place with the same evidence hashes to the same 12 hex characters. It
// is what the MCP item ids are built from, so an id an agent saw yesterday
// still names the same leak after a re-scan.
//
// A secret with a value atom is identified by the hash of its value, not by its
// redacted evidence, so renaming the variable around the same key does not
// change the id (a rename must not look like a fix). Every other finding, and a
// secret with no atom, keeps the evidence.
func Fingerprint(f Finding) string {
	if f.Fp != "" {
		return f.Fp
	}
	return computeFingerprint(f)
}

func computeFingerprint(f Finding) string {
	body := f.Evidence
	if h := secretAtomHash(f); h != "" {
		body = "secret:" + h
	}
	sum := sha256.Sum256([]byte(string(f.Category) + "|" + f.Location.File + f.Location.URL + "|" + body))
	return hex.EncodeToString(sum[:])[:12]
}

// secretAtomHash is the value hash a secret finding carries, or "" when it has none.
func secretAtomHash(f Finding) string {
	if f.Category != CatSecret {
		return ""
	}
	for _, a := range f.Atoms {
		if a.Kind == "secret" {
			return a.Hash
		}
	}
	return ""
}
