package overclock

import "crypto/ed25519"

// PublicKey is the key that verifies licences in every shipped build. It is
// public by design: the private half stays with Nucleus, never in this repo.
//
// Generated for the hackathon demo on 2026-12-06; the matching private key lives
// at ~/.config/sentinel/license.key on the signing machine. Rotating it means
// issuing a new build, which is the correct cost for a licence key. It was
// rotated once on 2026-12-06 because the demo vault (and with it the private
// half) did not survive the environment reset, and no licence had been issued
// to a real install yet.
var PublicKey = ed25519.PublicKey(mustBase64("uNkHxrqDkFkZnMLsOXNdEr6J3WP/rD5aJtA9+PVzx0U="))

func mustBase64(s string) []byte {
	b, err := decodeStd(s)
	if err != nil {
		panic("overclock: embedded public key is not base64")
	}
	return b
}
