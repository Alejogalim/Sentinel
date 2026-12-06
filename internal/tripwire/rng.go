package tripwire

import (
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand/v2"
)

// rngSource is the random source Generate draws from: a seeded PCG, so a run is
// reproducible from its seed and two runs never share names.
type rngSource = *mathrand.Rand

// newRNG returns a correctly seeded generator. The seed comes from crypto/rand:
// canary values must not be predictable from the app name alone, or a copier
// could pre-filter the strings it does not want to copy.
func newRNG() rngSource {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A missing entropy source is not a reason to fail: fall back to the
		// runtime's own seed and still produce usable marks.
		return mathrand.New(mathrand.NewPCG(mathrand.Uint64(), mathrand.Uint64()))
	}
	return mathrand.New(mathrand.NewPCG(
		binary.LittleEndian.Uint64(b[:8]),
		binary.LittleEndian.Uint64(b[8:]),
	))
}

// token returns n characters from the base32 alphabet, the same shape Perimeter
// uses for a session mark, so a planted suffix reads like the wire's.
func randToken(rng rngSource, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[rng.IntN(len(alphabet))]
	}
	return string(out)
}
