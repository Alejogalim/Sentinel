package adversary

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func serverPublishing(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != WellKnownPath {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOwnershipFileProof(t *testing.T) {
	const token = "sv-00112233445566778899aabbccddeeff"
	srv := serverPublishing(t, "sentinel-vantage ownership\n"+token+"\n", http.StatusOK)

	if err := VerifyOwnership(context.Background(), srv.URL, token, nil); err != nil {
		t.Fatalf("a published token was refused: %v", err)
	}
}

func TestOwnershipFileProofRejects(t *testing.T) {
	const token = "sv-00112233445566778899aabbccddeeff"
	for _, c := range []struct {
		why    string
		body   string
		status int
	}{
		{"no token", "something else", http.StatusOK},
		{"empty", "", http.StatusOK},
		{"token as a substring of a longer word", "not" + token + "really", http.StatusOK},
		{"404", token, http.StatusNotFound},
		{"500", token, http.StatusInternalServerError},
	} {
		srv := serverPublishing(t, c.body, c.status)
		err := VerifyOwnership(context.Background(), srv.URL, token, nil)
		if err == nil {
			t.Errorf("%s: the proof was accepted", c.why)
			continue
		}
		var oe *OwnershipError
		if !asOwnership(err, &oe) {
			t.Errorf("%s: error is %T, want *OwnershipError", c.why, err)
		}
	}
}

// asOwnership is a tiny errors.As without importing errors just for the test.
func asOwnership(err error, target **OwnershipError) bool {
	for err != nil {
		if oe, ok := err.(*OwnershipError); ok {
			*target = oe
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestOwnershipNeedsAToken(t *testing.T) {
	srv := serverPublishing(t, "anything", http.StatusOK)
	err := VerifyOwnership(context.Background(), srv.URL, "  ", nil)
	var oe *OwnershipError
	if !asOwnership(err, &oe) {
		t.Fatalf("error = %T", err)
	}
	if !strings.Contains(oe.Error(), "no ownership token") {
		t.Errorf("the message does not say the app has no token: %q", oe.Error())
	}
}

// The message has to tell the operator exactly what to publish, or the feature
// is a locked door with no sign on it.
func TestOwnershipErrorMessageIsActionable(t *testing.T) {
	const token = "sv-abc"
	srv := serverPublishing(t, "", http.StatusNotFound)
	err := VerifyOwnership(context.Background(), srv.URL, token, nil)
	var oe *OwnershipError
	if !asOwnership(err, &oe) {
		t.Fatalf("error = %T", err)
	}
	msg := oe.Error()
	for _, want := range []string{WellKnownPath, TXTRecordPrefix, token} {
		if !strings.Contains(msg, want) {
			t.Errorf("the message does not mention %q: %s", want, msg)
		}
	}
}

func TestNewOwnershipToken(t *testing.T) {
	a, err := NewOwnershipToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewOwnershipToken()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two tokens are identical")
	}
	if !strings.HasPrefix(a, "sv-") || len(a) != len("sv-")+32 {
		t.Errorf("token = %q, want sv- plus 32 hex chars", a)
	}
	if _, err := url.Parse("http://x/" + a); err != nil {
		t.Errorf("the token is not URL-safe: %v", err)
	}
}

func TestTokenHintIsStableAndNotSecret(t *testing.T) {
	a := TokenHint(1, "Tradequote")
	b := TokenHint(1, "Tradequote")
	if a != b {
		t.Error("the hint changes between calls")
	}
	if a == TokenHint(1, "Other") {
		t.Error("two app names share a hint")
	}
	if !strings.HasPrefix(a, "sv-") {
		t.Errorf("hint = %q", a)
	}
}

func TestNeedsOwnership(t *testing.T) {
	for _, c := range []struct {
		host string
		want bool
	}{
		{"127.0.0.1", false},
		{"::1", false},
		{"localhost", false},
		{"app.localhost", false},
		{"10.1.2.3", false},
		{"192.168.1.5", false},
		{"8.8.8.8", true},
		{"1.1.1.1", true},
	} {
		if got := NeedsOwnership(c.host); got != c.want {
			t.Errorf("NeedsOwnership(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestContainsTokenBoundaries(t *testing.T) {
	const token = "sv-abc"
	for _, body := range []string{
		token,
		"prefix " + token,
		token + " suffix",
		"line\n" + token + "\nline",
		"a," + token + ";b",
	} {
		if !containsToken(body, token) {
			t.Errorf("token not found in %q", body)
		}
	}
	for _, body := range []string{"", "sv-ab", "x" + token, token + "x", "sv-abcd"} {
		if containsToken(body, token) {
			t.Errorf("token found in %q, want no match", body)
		}
	}
}
