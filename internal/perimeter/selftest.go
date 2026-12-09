package perimeter

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"time"
)

const (
	// selftestHeader names a self-test request: its value is a nonce minted by
	// POST /selftest/nonce.
	selftestHeader = "X-Sentinel-Selftest"
	// selftestOKHeader marks every response served to a valid self-test request.
	selftestOKHeader = "X-Sentinel-Selftest-Ok"
	// selftestNonceTTL is how long a nonce works.
	selftestNonceTTL = 10 * time.Minute
	// maxSelftestNonces bounds the live nonce table.
	maxSelftestNonces = 256
)

// newSelftestNonce mints a 16-byte hex nonce valid for ten minutes.
func (g *Gateway) newSelftestNonce(now time.Time) (string, time.Time, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	nonce := hex.EncodeToString(raw[:])
	expires := now.Add(selftestNonceTTL)

	g.nonceMu.Lock()
	if len(g.nonces) >= maxSelftestNonces {
		for n, at := range g.nonces {
			if !now.Before(at) {
				delete(g.nonces, n)
			}
		}
		// Still full of live nonces: drop the one expiring first, so a caller
		// minting in a loop cannot grow the table without a bound.
		for len(g.nonces) >= maxSelftestNonces {
			oldest, oldestAt := "", time.Time{}
			for n, at := range g.nonces {
				if oldest == "" || at.Before(oldestAt) {
					oldest, oldestAt = n, at
				}
			}
			delete(g.nonces, oldest)
		}
	}
	g.nonces[nonce] = expires
	g.nonceMu.Unlock()
	return nonce, expires, nil
}

// selftestRequest reports whether r carries a valid, unexpired self-test nonce.
func (g *Gateway) selftestRequest(r *http.Request) bool {
	nonce := r.Header.Get(selftestHeader)
	if nonce == "" {
		return false
	}
	g.nonceMu.Lock()
	defer g.nonceMu.Unlock()
	expires, ok := g.nonces[nonce]
	if !ok {
		return false
	}
	if !time.Now().Before(expires) {
		delete(g.nonces, nonce)
		return false
	}
	return true
}

// serveSelftestNonce answers POST /selftest/nonce with a fresh nonce.
func (g *Gateway) serveSelftestNonce(w http.ResponseWriter, r *http.Request) {
	nonce, expires, err := g.newSelftestNonce(time.Now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot mint a nonce"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nonce":     nonce,
		"expiresAt": expires.UTC().Format(time.RFC3339),
	})
}
