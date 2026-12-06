package nightscope

import (
	"strings"
	"unicode"
)

// Similarity scores two product names in 0..1: the larger of their normalized
// word overlap and their Levenshtein ratio.
//
// Two signals rather than one because the two ways a lookalike names itself are
// different: "Trade Quote Pro" shares the words and scores 1.0 on overlap while
// its edit distance is poor, and "Tradeqoute" is one letter off and scores high
// on distance while sharing no word at all. Anything in between is left to the
// caller's threshold.
func Similarity(a, b string) float64 {
	ta, tb := nameTokens(a), nameTokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	return maxFloat(tokenOverlap(ta, tb), levenshteinRatio(strings.Join(ta, " "), strings.Join(tb, " ")))
}

// nameTokens lowercases a name and splits it into alphanumeric words, dropping
// filler that every listing carries ("app", "the", "pro", "mobile"): without
// that, "Tradequote" and "Tradequote Pro" differ by a word that means nothing.
func nameTokens(s string) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if fillerWords[f] || f == "" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// fillerWords are the words a listing adds that say nothing about whose it is.
var fillerWords = map[string]bool{
	"app": true, "apps": true, "the": true, "a": true, "an": true,
	"pro": true, "lite": true, "free": true, "mobile": true, "online": true,
	"for": true, "and": true, "of": true, "in": true,
}

// tokenOverlap is the Jaccard overlap of two token sets: shared words over
// words either side has.
func tokenOverlap(a, b []string) float64 {
	setA, setB := make(map[string]bool, len(a)), make(map[string]bool, len(b))
	for _, t := range a {
		setA[t] = true
	}
	for _, t := range b {
		setB[t] = true
	}
	shared := 0
	for t := range setA {
		if setB[t] {
			shared++
		}
	}
	union := len(setA) + len(setB) - shared
	if union == 0 {
		return 0
	}
	return float64(shared) / float64(union)
}

// levenshteinRatio is 1 - distance/longest length, so identical strings score 1
// and unrelated ones score low rather than 0: "tradequote" and "tradeqoute"
// score 0.9, which a threshold can accept.
func levenshteinRatio(a, b string) float64 {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 && len(rb) == 0 {
		return 0
	}
	longest := len(ra)
	if len(rb) > longest {
		longest = len(rb)
	}
	return 1 - float64(levenshtein(ra, rb))/float64(longest)
}

// levenshtein is the edit distance, one row of state instead of a matrix.
func levenshtein(a, b []rune) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = minInt(minInt(cur[j-1]+1, prev[j]+1), prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
