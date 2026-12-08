package synth

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

// The identity shapes a field can carry. A dash id ("AD-10222-L") keeps its lead, digits and
// trail in the Style itself; the other shapes are named here and carry only their length,
// because they have no literal to learn.
//
// The shape exists so a made id is inside the format the app really writes. Real catalogues use
// uuids, bare hex keys, plain digit ids and slugs as often as they use "AD-10222-L", and an id
// the format does not explain ("id-4128" beside "9f8c…") is the tell a clone's reader drops the
// row for.
const (
	// idUUID is 8-4-4-4-12 hexadecimal, as a v4 uuid writes it.
	idUUID = "uuid"
	// idHex is a fixed-length lowercase hexadecimal string.
	idHex = "hex"
	// idHexUpper is a fixed-length uppercase hexadecimal string.
	idHexUpper = "hexupper"
	// idDigits is a fixed-length string of digits.
	idDigits = "digits"
	// idSlug is lowercase words joined by "-".
	idSlug = "slug"
)

const (
	// idMaxLen bounds a learned length: an id longer than this is not a key a person reads, and
	// a made one would be a wall of hex.
	idMaxLen = 64
	// idAttempts is how many times a made id is re-derived before the row is given up for want
	// of an unused value.
	idAttempts = 16
	// maxSlugParts bounds the segments a slug pool keeps.
	maxSlugParts = 6
)

// identityStrings returns the written form of a field's values, so an id column is learned the
// same way whether the ids decode as strings or as numbers.
func identityStrings(vals []any) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		switch x := v.(type) {
		case string:
			if x != "" {
				out = append(out, x)
			}
		case json.Number:
			out = append(out, string(x))
		default:
			if f, ok := numericValue(v); ok && f == float64(int64(f)) {
				out = append(out, strconv.FormatInt(int64(f), 10))
			}
		}
	}
	return out
}

// learnIDShape returns the shape of an id column and its lengths, or "" when the values share no
// shape this package can reproduce.
//
// The shapes are tried from the most specific to the least: a uuid cannot be mistaken for a hex
// key, a plain digit string is a subset of hex, and a slug is lowercase words and digits. A shape
// has to cover 90% of the values: a column where a third of the ids are something else is not a
// format, and a made id would be the odd one out.
func learnIDShape(strs []string) (shape string, lens, weights []int) {
	if len(strs) == 0 {
		return "", nil, nil
	}
	need := len(strs) * 9 / 10
	if need < 1 {
		need = 1
	}
	count := func(f func(string) bool) int {
		n := 0
		for _, s := range strs {
			if f(s) {
				n++
			}
		}
		return n
	}
	switch {
	case count(isUUID) >= need:
		return idUUID, nil, nil
	case count(isLowerHex) >= need:
		return idHex, lengthsOf(strs), weightLens(strs)
	case count(isUpperHex) >= need:
		return idHexUpper, lengthsOf(strs), weightLens(strs)
	case count(isDigitString) >= need:
		// A plain digit column: the leading zero rule real ids follow is part of the format.
		return idDigits, lengthsOf(strs), weightLens(strs)
	case count(isSlug) >= need:
		return idSlug, slugLens(strs), nil
	}
	return "", nil, nil
}

// isUUID reports a canonical uuid: 8-4-4-4-12 lowercase or uppercase hex.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	groups := [5]int{8, 4, 4, 4, 12}
	i := 0
	for g, n := range groups {
		for range n {
			if i >= len(s) {
				return false
			}
			c := s[i]
			ok := c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
			if !ok {
				return false
			}
			i++
		}
		if g < len(groups)-1 {
			if i >= len(s) || s[i] != '-' {
				return false
			}
			i++
		}
	}
	return i == len(s)
}

// isLowerHex reports a lowercase hexadecimal string of at least four characters.
func isLowerHex(s string) bool {
	if len(s) < 4 || len(s) > idMaxLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	// An all-digit string is a digit id, not a hex key: the shapes are tried in that order, and
	// this keeps a digit column from being read as hex.
	return strings.IndexFunc(s, func(r rune) bool { return r >= 'a' && r <= 'f' }) >= 0
}

// isUpperHex reports an uppercase hexadecimal string of at least four characters.
func isUpperHex(s string) bool {
	if len(s) < 4 || len(s) > idMaxLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return strings.IndexFunc(s, func(r rune) bool { return r >= 'A' && r <= 'F' }) >= 0
}

// isDigitString reports a run of digits with no leading zero, the way a real id column writes one.
func isDigitString(s string) bool {
	if len(s) == 0 || len(s) > 18 || s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isSlug reports lowercase words joined by hyphens, at least two of them.
func isSlug(s string) bool {
	if len(s) < 3 || len(s) > 96 {
		return false
	}
	parts := strings.Split(s, "-")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := range len(p) {
			c := p[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
		}
	}
	return true
}

// lengthsOf returns the distinct lengths of strs.
func lengthsOf(strs []string) []int {
	seen := map[int]int{}
	for _, s := range strs {
		seen[len(s)]++
	}
	out := make([]int, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sortInts(out)
	return out
}

// weightLens returns the counts of the distinct lengths, parallel to lengthsOf's order.
func weightLens(strs []string) []int {
	counts := map[int]int{}
	for _, s := range strs {
		counts[len(s)]++
	}
	out := make([]int, 0, len(counts))
	for _, n := range lengthsOf(strs) {
		out = append(out, counts[n])
	}
	return out
}

// slugLens returns the distribution of part counts of a slug column.
func slugLens(strs []string) []int {
	counts := map[int]int{}
	for _, s := range strs {
		counts[len(strings.Split(s, "-"))]++
	}
	out := make([]int, 0, len(counts))
	for n := range counts {
		if n >= 2 && n <= maxSlugParts {
			out = append(out, n)
		}
	}
	sortInts(out)
	if len(out) == 0 {
		return []int{2}
	}
	return out
}

// sortInts sorts a small slice in place.
func sortInts(xs []int) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j] < xs[j-1]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

// slugSegs learns one word pool per slug position, so a made slug reads as another key of the
// same kind ("site-lights" beside "yard-signs") instead of as unrelated words.
func slugSegs(strs []string, parts int) []SegPool {
	pools := make([]SegPool, parts)
	for i := range pools {
		counts := map[string]int{}
		for _, s := range strs {
			got := strings.Split(s, "-")
			if len(got) != parts {
				continue
			}
			counts[got[i]]++
		}
		pools[i].Words, pools[i].Weights = topWeighted(counts, maxWords)
	}
	return pools
}

// makeShapeID builds an id in one of the learned shapes. It returns "" when the shape is not one
// this package can reproduce, which is how a caller learns that the row must not be served.
func makeShapeID(st Style, r *prng, h uint64, attempt int) string {
	v := mixHint(h, attempt)
	switch st.IDShape {
	case idUUID:
		b := idBytes(r, v, 16)
		b[6] = 0x40 | (b[6] & 0x0f) // version 4
		b[8] = 0x80 | (b[8] & 0x3f) // variant
		hexed := hex.EncodeToString(b)
		return hexed[0:8] + "-" + hexed[8:12] + "-" + hexed[12:16] + "-" + hexed[16:20] + "-" + hexed[20:32]
	case idHex:
		return hexString(r, v, pickInt(st.IDLens, st.IDLenWeights, r, 8), false)
	case idHexUpper:
		return hexString(r, v, pickInt(st.IDLens, st.IDLenWeights, r, 8), true)
	case idDigits:
		return digitString(v, pickInt(st.IDLens, st.IDLenWeights, r, 6))
	case idSlug:
		n := pickInt(st.IDLens, st.IDLenWeights, r, 2)
		parts := make([]string, 0, n)
		for i := range n {
			pool := SegPool{}
			if i < len(st.SlugSegs) {
				pool = st.SlugSegs[i]
			}
			if len(pool.Words) == 0 {
				return ""
			}
			// Two rounds of the strongest available mixing over the digest, the attempt and the
			// position: the three words of a slug are each spread over the whole pool, and a
			// re-derivation for a collision lands elsewhere instead of repeating the same slug.
			idx := splitmix(splitmix(v^uint64(attempt+1)) + uint64(i)*0x9e3779b97f4a7c15)
			parts = append(parts, pool.Words[int(idx%uint64(len(pool.Words)))])
		}
		return strings.Join(parts, "-")
	}
	return ""
}

// splitmix is the SplitMix64 finalizer: a bijective avalanche, so two inputs that differ in one bit
// land far apart. It is what spreads a digest over a vocabulary.
func splitmix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// mixHint varies the digest per attempt, so a colliding id is re-derived instead of extended:
// adding digits would leave the learned format and mark the row as generated. The attempt is folded
// through SplitMix, so attempt 1 and attempt 2 are as far apart as two unrelated digests - a shift
// would collapse them onto the same few values and repeat the id it was meant to escape.
func mixHint(h uint64, attempt int) uint64 {
	if attempt == 0 {
		return h
	}
	return splitmix(h + uint64(attempt)*0x9e3779b97f4a7c15)
}

// idBytes fills n bytes from the digest and the seed's stream.
func idBytes(r *prng, h uint64, n int) []byte {
	out := make([]byte, 0, n+8)
	var b [8]byte
	put := func(v uint64) {
		for i := range 8 {
			b[7-i] = byte(v >> (8 * i))
		}
		out = append(out, b[:]...)
	}
	put(h)
	for len(out) < n {
		put(r.next())
	}
	return out[:n]
}

// hexString renders n hexadecimal characters, in the case the column writes.
func hexString(r *prng, h uint64, n int, upper bool) string {
	if n < 1 || n > idMaxLen {
		return ""
	}
	digits := "0123456789abcdef"
	if upper {
		digits = "0123456789ABCDEF"
	}
	raw := idBytes(r, h, (n+1)/2)
	var b strings.Builder
	b.Grow(n)
	for _, by := range raw {
		b.WriteByte(digits[by>>4])
		if b.Len() == n {
			break
		}
		b.WriteByte(digits[by&0x0f])
	}
	return b.String()[:n]
}

// digitString renders n digits as a real id column writes them: no leading zero, so the value
// reads as a number a person could key in.
func digitString(h uint64, n int) string {
	if n < 1 || n > 18 {
		return ""
	}
	span := uint64(1)
	for range n - 1 {
		span *= 10
	}
	return strconv.FormatUint(span+h%(span*9), 10)
}
