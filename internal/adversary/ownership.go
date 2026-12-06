package adversary

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Ownership is how a public target is allowed without an environment variable
// and without trusting a checkbox.
//
// The rule the product already had — "a public address needs both
// SENTINEL_VANTAGE_ALLOW_REMOTE=1 and consent" — is an honour system: the
// operator says the site is theirs. That is fine for a demo and wrong for a real
// tool, because an honour system is exactly what someone attacking a stranger's
// site would also click. The answer every serious scanner uses is proof, the
// same one Search Console uses: publish a token at a location only the owner can
// write to.
//
// Vantage accepts two proofs, because a target may have neither:
//
//   - a file at /.well-known/sentinel-vantage.txt containing the app's token;
//   - a DNS TXT record at _sentinel-vantage.<host> containing it.
//
// Loopback and private addresses need no proof: reaching them already means
// being on the machine or the network they live on. Only a public host has to
// prove it.
const (
	// WellKnownPath is where the file proof lives.
	WellKnownPath = "/.well-known/sentinel-vantage.txt"
	// TXTRecordPrefix is the name the DNS proof lives under.
	TXTRecordPrefix = "_sentinel-vantage."
)

// OwnershipError explains what a target must publish. It is worded so the
// operator can fix it without reading code.
type OwnershipError struct {
	Host  string
	Token string
	Err   error
}

func (e *OwnershipError) Error() string {
	if e.Token == "" {
		return fmt.Sprintf("%s is a public address and this app has no ownership token. Add the app's token as a file at %s or a TXT record at %s%s, then run again",
			e.Host, WellKnownPath, TXTRecordPrefix, e.Host)
	}
	detail := ""
	if e.Err != nil {
		detail = " (" + e.Err.Error() + ")"
	}
	return fmt.Sprintf("%s is a public address and the ownership proof was not found%s. Publish %q at %s or as a TXT record at %s%s",
		e.Host, detail, e.Token, WellKnownPath, TXTRecordPrefix, e.Host)
}

func (e *OwnershipError) Unwrap() error { return e.Err }

// NewOwnershipToken mints a token: enough randomness that it cannot be guessed,
// plain hex so it pastes into a DNS record without escaping.
func NewOwnershipToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("adversary: ownership token: %w", err)
	}
	return "sv-" + hex.EncodeToString(b), nil
}

// VerifyOwnership checks a target's proof. It is a network operation: a file
// proof is one request, and the DNS proof is one lookup. Both are bounded and
// both are read-only.
func VerifyOwnership(ctx context.Context, rawURL, token string, resolver *net.Resolver) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	host := u.Hostname()
	token = strings.TrimSpace(token)
	if token == "" {
		return &OwnershipError{Host: host}
	}

	// One attempt each, in the order that is cheapest for the operator to set up.
	outcome := make([]string, 0, 2)
	if err := verifyFileProof(ctx, u, token); err != nil {
		outcome = append(outcome, "file: "+err.Error())
	} else {
		return nil
	}
	if err := verifyDNSProof(ctx, host, token, resolver); err != nil {
		outcome = append(outcome, "dns: "+err.Error())
	} else {
		return nil
	}
	return &OwnershipError{Host: host, Token: token, Err: errors.New(strings.Join(outcome, "; "))}
}

// verifyFileProof reads the well-known file and looks for the token.
func verifyFileProof(ctx context.Context, u *url.URL, token string) error {
	probe := *u
	probe.Path = WellKnownPath
	probe.RawQuery = ""
	probe.Fragment = ""
	probe.User = nil

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probe.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "SentinelVantageOwnership/0.1")
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a redirect is not a proof
		},
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s answered %d", WellKnownPath, res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if err != nil {
		return err
	}
	if !containsToken(string(body), token) {
		return fmt.Errorf("%s does not contain the token", WellKnownPath)
	}
	return nil
}

// verifyDNSProof reads the TXT record and looks for the token.
func verifyDNSProof(ctx context.Context, host, token string, resolver *net.Resolver) error {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	records, err := resolver.LookupTXT(lookupCtx, TXTRecordPrefix+strings.TrimSuffix(host, "."))
	if err != nil {
		return err
	}
	for _, r := range records {
		if containsToken(r, token) {
			return nil
		}
	}
	return fmt.Errorf("no TXT record at %s%s carries the token", TXTRecordPrefix, host)
}

// containsToken looks for the token as a whole word. A substring match would let
// a longer unrelated string satisfy a shorter token.
var tokenBoundary = regexp.MustCompile(`(?i)[^a-z0-9_-]`)

func containsToken(body, token string) bool {
	if token == "" {
		return false
	}
	fields := tokenBoundary.Split(strings.TrimSpace(body), -1)
	for _, f := range fields {
		if strings.EqualFold(strings.TrimSpace(f), token) {
			return true
		}
	}
	return false
}

// TokenHint is the value a target should publish, derived from the app so a
// screen can show it before the operator has minted anything. It is NOT a
// secret: it is a name the owner publishes on purpose, and deriving it from the
// app id keeps a reinstall from needing a new one.
func TokenHint(appID int64, appName string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("sentinel-vantage:%d:%s", appID, strings.TrimSpace(appName))))
	return "sv-" + hex.EncodeToString(sum[:16])
}

// NeedsOwnership reports whether a host is one that has to prove itself. It is
// the same predicate the scope guard uses, so the two cannot disagree.
func NeedsOwnership(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return !privateIP(ip)
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return false
	}
	// A name has to be resolved to know; without a resolution it is treated as
	// public, which errs toward asking for proof.
	addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
	if err != nil {
		return true
	}
	for _, a := range addrs {
		if !privateIP(a.IP) {
			return true
		}
	}
	return false
}
