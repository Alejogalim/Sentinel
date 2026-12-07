package dragnet

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint identifies a Dragnet finding across scans: the same leak in the
// same place with the same evidence hashes to the same 12 hex characters. It
// is what the MCP item ids are built from, so an id an agent saw yesterday
// still names the same leak after a re-scan.
func Fingerprint(f Finding) string {
	sum := sha256.Sum256([]byte(string(f.Category) + "|" + f.Location.File + f.Location.URL + "|" + f.Evidence))
	return hex.EncodeToString(sum[:])[:12]
}
