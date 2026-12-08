package witness

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

// fixtureBundle is deterministic, so the digest in freetsaFixtureDigest can be
// recomputed by anyone from the constants below, with no filesystem involved.
// fixtureBundle is the bundle the pasted FreeTSA token was stamped over. It is
// built with the legacy digest rule on purpose: the fixture predates the v2
// rule, and this test is about the imprint, not about which fields are covered.
func fixtureBundle(t *testing.T) Bundle {
	t.Helper()
	subj := Subject{
		Kind:  "folder",
		Name:  "witness-fixture",
		Files: []FileHash{{Path: "app.ts", SHA256: strings.Repeat("a", 64)}},
	}
	canaries := []string{"resolveTenantLedgerAliasV7"}
	legacy, err := Digest(subj, canaries)
	if err != nil {
		t.Fatalf("fixture digest: %v", err)
	}
	b := Bundle{V: 1, Subject: subj, Canaries: canaries, Created: testTime().UTC().Format(time.RFC3339), Digest: legacy}
	if err != nil {
		t.Fatalf("fixture bundle: %v", err)
	}
	return b
}

// TestStampAndVerifyLive is the one test that needs the internet. It stamps a
// fresh bundle and checks the whole path an operator sees.
func TestStampAndVerifyLive(t *testing.T) {
	// FreeTSA was down on 2026-12-07; Witness now falls back to DigiCert then Sectigo.
	requireNetwork(t, "freetsa.org:443", "timestamp.digicert.com:80", "timestamp.sectigo.com:80")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	b := fixtureBundle(t)
	stamped, err := Stamp(ctx, b)
	if err != nil {
		t.Fatalf("stamp: %v", err)
	}
	if !slices.Contains(TSAURLs, stamped.URL) {
		t.Errorf("tsa url = %q, want one of %v", stamped.URL, TSAURLs)
	}
	t.Logf("MEASURE: live stamp granted by %s", stamped.URL)
	b.TSA = &stamped

	ok, problems := VerifyTSA(b)
	if !ok {
		t.Fatalf("VerifyTSA on a fresh stamp: %v", problems)
	}

	// What we store must be a real DER TimeStampResp: one SEQUENCE holding the
	// PKI status and the token, with nothing after it.
	der, err := base64.StdEncoding.DecodeString(stamped.Token)
	if err != nil {
		t.Fatalf("token is not base64: %v", err)
	}
	var parts []asn1.RawValue
	rest, err := asn1.Unmarshal(der, &parts)
	if err != nil {
		t.Fatalf("token is not DER: %v", err)
	}
	if len(rest) != 0 {
		t.Errorf("%d bytes trail the timestamp reply", len(rest))
	}
	if len(parts) < 2 || parts[0].Tag != asn1.TagSequence || parts[1].Tag != asn1.TagSequence {
		t.Fatalf("timestamp reply has %d parts, want a status and a token", len(parts))
	}
	ts, err := timestamp.ParseResponse(der)
	if err != nil {
		t.Fatalf("reply does not parse as an RFC 3161 answer: %v", err)
	}
	if ts.Time.IsZero() {
		t.Error("reply carries no genTime")
	}

	// Regeneration aid: the offline test holds a copy of this reply.
	t.Logf("fixture digest: %s", b.Digest)
	t.Logf("fixture token: %s", stamped.Token)
}

// A real FreeTSA reply, stamped 2026-12-06 for freetsaFixtureDigest. It is
// pasted here so the offline check runs on a machine with no network at all:
// the pass test is "a snapshot verifies with networking off", and a test that
// stamps first can only prove that when there is a network to stamp over.
const (
	freetsaFixtureDigest = "c7c58a2cfb7d8230aa20d6777131e36975abbf40c000b9f2bfb9f6fc55822ef8"
	freetsaFixtureToken  = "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"
)

func TestVerifyTSAOffline(t *testing.T) {
	if freetsaFixtureToken == "" {
		t.Fatal("offline fixture token is missing")
	}
	b := Bundle{V: 1, Digest: freetsaFixtureDigest, TSA: &TSA{URL: TSAURL, Token: freetsaFixtureToken}}

	// Any attempt to reach a network fails the test, so "offline" is proven
	// rather than assumed.
	restore := withoutNetwork(t)
	defer restore()

	ok, problems := VerifyTSA(b)
	if !ok {
		t.Fatalf("VerifyTSA without a network: %v", problems)
	}
}

func TestVerifyTSARejectsTamperedDigest(t *testing.T) {
	if freetsaFixtureToken == "" {
		t.Fatal("offline fixture token is missing")
	}
	b := Bundle{V: 1, Digest: freetsaFixtureDigest, TSA: &TSA{URL: TSAURL, Token: freetsaFixtureToken}}
	b.Digest = flipDigest(t, b.Digest) // the smallest edit an attacker makes

	ok, problems := VerifyTSA(b)
	if ok {
		t.Fatal("VerifyTSA accepted a bundle whose digest was edited after stamping")
	}
	if !hasProblem(problems, "different digest") {
		t.Fatalf("problems = %v, want one naming the digest mismatch", problems)
	}
}

func TestVerifyTSARejectsMissingToken(t *testing.T) {
	ok, problems := VerifyTSA(Bundle{Digest: strings.Repeat("ab", 32)})
	if ok {
		t.Fatal("VerifyTSA accepted a bundle with no timestamp")
	}
	if !hasProblem(problems, "no timestamp") {
		t.Fatalf("problems = %v, want one saying the bundle has no timestamp", problems)
	}
}

// TestEmbeddedFreeTSACerts checks the pasted bytes are the pair they claim to
// be: a bad paste would otherwise only show up as a mysterious verify failure.
func TestEmbeddedFreeTSACerts(t *testing.T) {
	root, leaf, err := freeTSA()
	if err != nil {
		t.Fatalf("embedded certificates: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: testTime().Add(24 * time.Hour),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil {
		t.Fatalf("embedded TSA certificate does not chain to the embedded root: %v", err)
	}
}

// TestStampFallsBackInOrder breaks the first three authorities in the ways real
// ones break (a 500, a 200 with no token, a 503) and checks that Stamp asks each
// one exactly once, in order, and reports every failure by URL.
func TestStampFallsBackInOrder(t *testing.T) {
	var mu sync.Mutex
	var order []string
	server := func(name string, status int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	first := server("first", http.StatusInternalServerError, "boom")
	second := server("second", http.StatusOK, "not a timestamp reply")
	third := server("third", http.StatusServiceUnavailable, "busy")
	t.Setenv("SENTINEL_TSA_URLS", first+","+second+","+third)

	_, err := Stamp(context.Background(), fixtureBundle(t))
	if err == nil {
		t.Fatal("Stamp succeeded although no authority granted a token")
	}
	for _, u := range []string{first, second, third} {
		if !strings.Contains(err.Error(), u) {
			t.Errorf("error %q does not name %s", err, u)
		}
	}
	if want := []string{"first", "second", "third"}; !slices.Equal(order, want) {
		t.Errorf("authorities were asked in order %v, want %v", order, want)
	}
}

// publicFixtureDigest is the bundle digest the DigiCert fixture was stamped over.
// The fixture is a public timestamp token over this fixed test string, not a
// secret. Its message imprint is SHA-256 of the ASCII digest, which `printf '%s'
// <digest> | sha256sum` reproduces, and `openssl ts -verify` can check the token.
const publicFixtureDigest = "fixture-digest-for-public-tsa"

// TestVerifyPublicTSAFixture verifies a real DigiCert RFC 3161 reply, captured
// for publicFixtureDigest, with networking off. It needs DigiCert's root in the
// operating system's trust store, so a machine without it fails here loudly.
func TestVerifyPublicTSAFixture(t *testing.T) {
	der, err := os.ReadFile("testdata/digicert-tsr.der")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	b := Bundle{
		V:      1,
		Digest: publicFixtureDigest,
		TSA:    &TSA{URL: "http://timestamp.digicert.com", Token: base64.StdEncoding.EncodeToString(der)},
	}

	restore := withoutNetwork(t)
	defer restore()

	if ok, problems := VerifyTSA(b); !ok {
		t.Fatalf("VerifyTSA on the DigiCert fixture: %v", problems)
	}

	b.Digest = flipDigest(t, b.Digest)
	ok, problems := VerifyTSA(b)
	if ok {
		t.Fatal("VerifyTSA accepted a DigiCert token over an edited digest")
	}
	if !hasProblem(problems, "different digest") {
		t.Fatalf("problems = %v, want one naming the digest mismatch", problems)
	}
}

// --- helpers ---

// requireNetwork skips the test unless at least one of addrs accepts a TCP
// connection. A live test needs one reachable authority, not a specific one.
func requireNetwork(t *testing.T, addrs ...string) {
	t.Helper()
	var last error
	for _, addr := range addrs {
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		last = err
	}
	t.Skipf("skipping live TSA test: no network to any of %v (%v)", addrs, last)
}

// noNetworkTransport fails every request, so a test can prove the code under it
// is offline.
type noNetworkTransport struct{ t *testing.T }

func (tr noNetworkTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.t.Errorf("verification tried to reach %s; it must not use the network", r.URL)
	return nil, errors.New("network disabled by the test")
}

func withoutNetwork(t *testing.T) func() {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = noNetworkTransport{t}
	return func() { http.DefaultTransport = old }
}

// TestImprintMatchesDocumentedRule pins what the authority was asked to sign:
// SHA-256 over the ASCII hex digest, not over the raw 32 digest bytes. A change
// to that rule must break this test, not silently invalidate every old bundle.
func TestImprintMatchesDocumentedRule(t *testing.T) {
	if freetsaFixtureToken == "" {
		t.Fatal("offline fixture token is missing")
	}
	der, err := base64.StdEncoding.DecodeString(freetsaFixtureToken)
	if err != nil {
		t.Fatalf("fixture token is not base64: %v", err)
	}
	ts, err := timestamp.ParseResponse(der)
	if err != nil {
		t.Fatalf("fixture token does not parse: %v", err)
	}
	if got := fixtureBundle(t).Digest; got != freetsaFixtureDigest {
		t.Fatalf("fixture digest = %s, but the pasted token was stamped over %s", got, freetsaFixtureDigest)
	}
	want := sha256.Sum256([]byte(freetsaFixtureDigest))
	if string(ts.HashedMessage) != string(want[:]) {
		t.Fatal("the token does not cover SHA-256 of the ASCII hex digest")
	}
}
