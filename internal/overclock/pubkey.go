package overclock

import "crypto/ed25519"

// PublicKey is the key that verifies licences in every shipped build. It is
// public by design: the private half stays with Nucleus, never in this repo.
//
// Generated for the hackathon demo on 2026-12-06; the matching private key lives
// at ~/.config/sentinel/license.key on the signing machine. Rotating it means
// issuing a new build, which is the correct cost for a licence key.
var PublicKey = ed25519.PublicKey(mustBase64("WEbepAlENVDGCMKeYHBvBTfjn1SgbxOORls3U3WIyG4="))

func mustBase64(s string) []byte {
	b, err := decodeStd(s)
	if err != nil {
		panic("overclock: embedded public key is not base64")
	}
	return b
}
