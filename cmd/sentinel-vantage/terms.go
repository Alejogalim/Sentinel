package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// errTermsNonASCII reports a licence or contact that still contains a character
// the honest files cannot carry. The API answers 422: the request was understood,
// and the value needs a plain-ASCII replacement before it can be saved.
var errTermsNonASCII = errors.New("the text can only use plain English characters")

// termsFolds are the typographic characters people paste into a licence or an
// address. They are folded to the ASCII a plain text file can carry; everything
// else outside ASCII is refused, not guessed at.
var termsFolds = map[rune]string{
	'©': "(c)", '®': "(r)", '™': "(tm)",
	'‘': "'", '’': "'", '‚': "'", '‛': "'", '′': "'",
	'“': `"`, '”': `"`, '„': `"`, '‟': `"`, '″': `"`,
	'‹': "<", '›': ">",
	'–': "-", '—': "-", '‒': "-", '―': "-", '−': "-", '‐': "-", '‑': "-",
	'…':      "...",
	'×':      "x",
	'\u00a0': " ", '\u2007': " ", '\u2009': " ", '\u202f': " ", '\u3000': " ",
}

// normalizeTerms folds the typographic punctuation a licence or contact may carry
// into ASCII, then refuses anything else outside ASCII. The honest files are
// written verbatim and linted as plain ASCII, so this is the one place the value
// is made usable rather than a later screen failing over it.
func normalizeTerms(license, contact string) (string, string, error) {
	l, err := asciiTerms(strings.TrimSpace(license))
	if err != nil {
		return "", "", fmt.Errorf("%w: the licence has %v", errTermsNonASCII, err)
	}
	c, err := asciiTerms(strings.TrimSpace(contact))
	if err != nil {
		return "", "", fmt.Errorf("%w: the contact has %v", errTermsNonASCII, err)
	}
	return l, c, nil
}

// asciiTerms folds the known punctuation and rejects any other non-ASCII rune.
func asciiTerms(s string) (string, error) {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		if folded, ok := termsFolds[r]; ok {
			b.WriteString(folded)
			continue
		}
		return "", fmt.Errorf("%q", r)
	}
	return b.String(), nil
}

// writeTermsError answers a refused licence or contact: a value that still has a
// non-ASCII character is a 422 with the plain sentence the form shows, anything
// else stays whatever the caller decided.
func writeTermsError(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, errTermsNonASCII) {
		return false
	}
	writeError(w, http.StatusUnprocessableEntity, fmt.Errorf("%s. Replace it with plain English letters, numbers and punctuation, then save again", err))
	return true
}
