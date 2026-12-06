package maze

import (
	"crypto/ed25519"
	"errors"
)

// ErrBlocked is returned when a draft has problems severe enough that signing it
// would be wrong.
var ErrBlocked = errors.New("maze: the draft has blocking problems")

// ApproveChecked is the only approved way to sign a draft: it lints, refuses to
// sign anything with a blocking problem, and returns the problems either way.
//
// This lives in the package rather than in an HTTP handler so the rule is
// testable and cannot be skipped by a caller that forgets to lint first. The UI
// disables the button as a convenience; this is the gate that matters.
func ApproveChecked(b Bundle, key ed25519.PrivateKey) (Bundle, []Problem, error) {
	problems := Lint(b)
	if Blocking(problems) {
		return b, problems, ErrBlocked
	}
	signed, err := Approve(b, key)
	return signed, problems, err
}
