package synth

import (
	"crypto/sha256"
	"encoding/binary"
)

// prng is a deterministic byte stream: SHA-256 over the seed and a block counter. It is not
// a cryptography API and nothing secret is derived from it - it exists so that the same seed
// yields the same record on every machine and every Go release, which math/rand does not
// promise.
type prng struct {
	seed []byte
	ctr  uint64
	buf  [prngBlock]byte
	pos  int
}

// prngBlock is the size of prng.buf, and so of one SHA-256 block of stream.
const prngBlock = 32

// newPRNG returns a generator for seed. Seeds are domain-separated by the caller, so a
// record seed and an id seed never produce the same stream. The buffer starts full, so the
// first next fills it before reading.
func newPRNG(seed []byte) *prng {
	return &prng{seed: append([]byte(nil), seed...), pos: prngBlock}
}

// next returns the next eight bytes as an integer.
func (r *prng) next() uint64 {
	if r.pos+8 > len(r.buf) {
		h := sha256.New()
		_, _ = h.Write(r.seed)
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], r.ctr)
		_, _ = h.Write(c[:])
		copy(r.buf[:], h.Sum(nil))
		r.ctr++
		r.pos = 0
	}
	v := binary.BigEndian.Uint64(r.buf[r.pos:])
	r.pos += 8
	return v
}

// Intn returns an integer in [0, n). A call is consumed even when n < 2, so the stream stays
// aligned whoever asks.
func (r *prng) Intn(n int) int {
	v := r.next()
	if n <= 1 {
		return 0
	}
	return int(v % uint64(n))
}

// Float returns a number in [0, 1).
func (r *prng) Float() float64 {
	return float64(r.next()>>11) / float64(uint64(1)<<53)
}

// pick returns one of vals, weighted by weights (a nil or mismatched weights slice is
// uniform). It returns "" when vals is empty.
func (r *prng) pick(vals []string, weights []int) string {
	if len(vals) == 0 {
		return ""
	}
	if len(weights) != len(vals) {
		return vals[r.Intn(len(vals))]
	}
	total := 0
	for _, w := range weights {
		if w > 0 {
			total += w
		}
	}
	if total <= 0 {
		return vals[r.Intn(len(vals))]
	}
	n := r.Intn(total)
	for i, w := range weights {
		if w <= 0 {
			continue
		}
		if n < w {
			return vals[i]
		}
		n -= w
	}
	return vals[len(vals)-1]
}

// pickRune returns one of rs, weighted by weights.
func (r *prng) pickRune(rs []rune, weights []int) rune {
	if len(rs) == 0 {
		return 0
	}
	if len(weights) != len(rs) {
		return rs[r.Intn(len(rs))]
	}
	total := 0
	for _, w := range weights {
		if w > 0 {
			total += w
		}
	}
	if total <= 0 {
		return rs[r.Intn(len(rs))]
	}
	n := r.Intn(total)
	for i, w := range weights {
		if w <= 0 {
			continue
		}
		if n < w {
			return rs[i]
		}
		n -= w
	}
	return rs[len(rs)-1]
}

// seed joins domain and parts into one seed, with a separator so two different part splits
// never collide.
func seed(domain []byte, parts ...[]byte) []byte {
	out := make([]byte, 0, len(domain)+16)
	out = append(out, domain...)
	for _, p := range parts {
		out = append(out, 0x1f)
		out = append(out, p...)
	}
	return out
}
