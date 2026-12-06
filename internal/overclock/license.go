// Package overclock issues and verifies Pro licences.
//
// A licence is a small signed token — email, plan, expiry — verified with an
// Ed25519 public key that ships inside Vantage. That is what makes activation
// work offline: the app never calls the server to check, it checks the signature.
package overclock

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Plans. Overclock is the paid tier; Student is the same tier at a lower price,
// kept separate so the demo can show both.
const (
	PlanFree      = "free"
	PlanOverclock = "overclock"
	PlanStudent   = "student"
)

// Claims is the signed payload (WORKFLOW.md: {email, plan, exp}).
type Claims struct {
	Email string `json:"email"`
	Plan  string `json:"plan"`
	Exp   int64  `json:"exp"` // unix seconds; 0 means "never"
}

// Errors callers branch on, so the UI can say why activation failed.
var (
	ErrMalformed = errors.New("overclock: licence is not a valid token")
	ErrSignature = errors.New("overclock: licence signature does not verify")
	ErrExpired   = errors.New("overclock: licence has expired")
	ErrPlan      = errors.New("overclock: licence plan is not recognised")
)

// tokenPrefix is part of the token so a token from another product cannot be
// pasted in and accepted.
const tokenPrefix = "ovc1"

// Issue signs claims into a token: ovc1.<payload>.<signature>, both base64url.
func Issue(priv ed25519.PrivateKey, c Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("overclock: private key has the wrong size")
	}
	if c.Plan == "" {
		c.Plan = PlanOverclock
	}
	if !KnownPlan(c.Plan) {
		return "", ErrPlan
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	signed := tokenPrefix + "." + payload
	sig := ed25519.Sign(priv, []byte(signed))
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks the signature and the expiry. `now` is a parameter so tests can
// move the clock, and so a caller can be explicit about what "now" means.
func Verify(pub ed25519.PublicKey, token string, now time.Time) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != tokenPrefix {
		return Claims{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	if len(pub) != ed25519.PublicKeySize {
		return Claims{}, errors.New("overclock: public key has the wrong size")
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, ErrSignature
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	var c Claims
	if err := json.Unmarshal(body, &c); err != nil {
		return Claims{}, ErrMalformed
	}
	if !KnownPlan(c.Plan) {
		return Claims{}, ErrPlan
	}
	if c.Exp != 0 && now.Unix() > c.Exp {
		return Claims{}, ErrExpired
	}
	return c, nil
}

// KnownPlan reports whether a plan name is one this build understands.
func KnownPlan(p string) bool {
	switch p {
	case PlanFree, PlanOverclock, PlanStudent:
		return true
	}
	return false
}

// Feature is a capability gated behind Overclock.
type Feature string

const (
	FeatureHostedPerimeter Feature = "hosted_perimeter"
	FeatureNightscope      Feature = "nightscope"
	FeatureLineup          Feature = "lineup"
	FeatureCloudAI         Feature = "cloud_ai"
)

// Gated lists every gated feature, for the upgrade screen.
var Gated = []Feature{FeatureHostedPerimeter, FeatureNightscope, FeatureLineup, FeatureCloudAI}

// Allowed reports whether a plan unlocks a feature. Free unlocks none of them.
func Allowed(plan string, f Feature) bool {
	switch plan {
	case PlanOverclock, PlanStudent:
		return true
	default:
		return false
	}
}

// Status is the small view the UI shows.
type Status struct {
	Plan     string   `json:"plan"`
	Email    string   `json:"email,omitempty"`
	Expires  string   `json:"expires,omitempty"`
	Active   bool     `json:"active"`
	Unlocked []string `json:"unlocked"`
	Locked   []string `json:"locked"`
}

// IsPaid reports whether a plan is a paid tier. Free is a real plan value, but
// it is not an entitlement, and Status.Active must not describe it as one.
func IsPaid(plan string) bool {
	return plan == PlanOverclock || plan == PlanStudent
}

// Describe turns verified claims into the status the UI renders.
//
// Active means "a paid licence is in force right now". A free install is not
// active: the field exists to answer "is this user entitled", and a free status
// reporting true would let a caller that checks Active alone unlock everything.
func Describe(c Claims, now time.Time) Status {
	active := IsPaid(c.Plan) && (c.Exp == 0 || now.Unix() <= c.Exp)
	// Both lists are always non-nil: a nil slice marshals to JSON null, and the
	// UI maps over both fields, so "no unlocked features" must be [] not null.
	st := Status{
		Plan:     c.Plan,
		Email:    c.Email,
		Active:   active,
		Unlocked: []string{},
		Locked:   []string{},
	}
	if c.Exp != 0 {
		st.Expires = time.Unix(c.Exp, 0).UTC().Format(time.RFC3339)
	}
	for _, f := range Gated {
		// Entitlement needs Active, not just a paid plan name: an expired
		// licence must not unlock anything.
		if active && Allowed(st.Plan, f) {
			st.Unlocked = append(st.Unlocked, string(f))
		} else {
			st.Locked = append(st.Locked, string(f))
		}
	}
	return st
}

// FreeStatus is what an unlicensed install reports.
func FreeStatus() Status { return Describe(Claims{Plan: PlanFree}, time.Now()) }
