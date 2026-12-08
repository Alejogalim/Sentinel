package perimeter

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
	"time"
)

func helloWith(ciphers []uint16, curves []tls.CurveID, alpn []string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{CipherSuites: ciphers, SupportedCurves: curves, SupportedProtos: alpn}
}

// The fingerprint must be stable for one client stack and different for another,
// independently of the User-Agent it sends.
func TestTLSFingerprintDistinguishesClientStacks(t *testing.T) {
	chrome := helloWith([]uint16{0x1301, 0x1302}, []tls.CurveID{tls.X25519, tls.CurveP256}, []string{"h2", "http/1.1"})
	goClient := helloWith([]uint16{0x1301}, []tls.CurveID{tls.X25519}, []string{"h2"})

	a := FingerprintTLS(chrome)
	if a == "" || len(a) != 16 {
		t.Fatalf("fingerprint = %q, want 16 hex chars", a)
	}
	if again := FingerprintTLS(chrome); again != a {
		t.Fatalf("the same handshake gave %q then %q", a, again)
	}
	if b := FingerprintTLS(goClient); b == a {
		t.Fatal("a different handshake produced the same fingerprint")
	}
	if FingerprintTLS(nil) != "" {
		t.Fatal("a nil hello produced a fingerprint")
	}
}

// The handshake happens before the request, so the gateway has to join the two.
func TestTLSNoteReachesTheSession(t *testing.T) {
	g := testGateway(t, testConfig("http://up.example"), nil)
	addr := "127.0.0.1:5555"
	NoteTLS(addr, "abc123")
	t.Cleanup(func() { forgetTLS(addr) })

	req := httptest.NewRequest("GET", "http://gw/api/materials", nil)
	req.RemoteAddr = addr
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/124")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)

	s := onlySession(t, g)
	if s.TLS != "abc123" {
		t.Fatalf("session TLS = %q, want the handshake fingerprint", s.TLS)
	}
}

func TestTLSNotesExpire(t *testing.T) {
	addr := "127.0.0.1:5556"
	NoteTLS(addr, "old")
	handshakes.mu.Lock()
	e := handshakes.entries[addr]
	e.seen = time.Now().Add(-3 * time.Minute)
	handshakes.entries[addr] = e
	handshakes.mu.Unlock()
	if got := LookupTLS(addr); got != "" {
		t.Fatalf("stale note = %q, want empty", got)
	}
}
