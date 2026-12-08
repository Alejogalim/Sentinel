package perimeter

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A TLS fingerprint is what the client's handshake says about the software it
// really is, independent of the User-Agent header it typed. A browser and a
// Go/Python client send different cipher suites, curves, signature schemes and
// ALPN lists; two clients that claim the same browser but cannot agree on a
// handshake are not the same client. It is not JA4 (that needs the exact
// extension order Go does not expose), but it is the same idea and it is enough
// to separate "a script wearing a browser name" from a real browser.
//
// The value is a 16-character hex digest of the ordered, normalised lists. It is
// stable for a given client build and changes with it, which is exactly what a
// fingerprint is for.
func FingerprintTLS(chi *tls.ClientHelloInfo) string {
	if chi == nil {
		return ""
	}
	var b strings.Builder
	writeNums := func(name string, vals []uint16) {
		b.WriteString(name)
		b.WriteByte('=')
		for _, v := range vals {
			b.WriteString(strconv.Itoa(int(v)))
			b.WriteByte(',')
		}
		b.WriteByte(';')
	}
	writeStrs := func(name string, vals []string) {
		b.WriteString(name)
		b.WriteByte('=')
		cp := append([]string(nil), vals...)
		sort.Strings(cp)
		b.WriteString(strings.Join(cp, ","))
		b.WriteByte(';')
	}
	// Order is kept for the numeric lists: a client that offers the same suites
	// in a different order is a different client.
	writeNums("c", chi.CipherSuites)
	writeNums("v", chi.SupportedVersions)
	writeNums("s", stringSchemeNums(chi.SignatureSchemes))
	writeStrs("e", curveNames(chi.SupportedCurves))
	writeStrs("p", pointNames(chi.SupportedPoints))
	writeStrs("a", chi.SupportedProtos)
	if chi.ServerName != "" {
		b.WriteString("sni=1;")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:16]
}

func stringSchemeNums(schemes []tls.SignatureScheme) []uint16 {
	out := make([]uint16, len(schemes))
	for i, s := range schemes {
		out[i] = uint16(s)
	}
	return out
}

func curveNames(curves []tls.CurveID) []string {
	out := make([]string, len(curves))
	for i, c := range curves {
		out[i] = strconv.Itoa(int(c))
	}
	return out
}

func pointNames(points []uint8) []string {
	out := make([]string, len(points))
	for i, p := range points {
		out[i] = strconv.Itoa(int(p))
	}
	return out
}

// tlsSeen remembers the fingerprint of the handshake that opened each connection,
// so the request that follows can be scored with it. A handshake happens before
// ServeHTTP, and the *http.Request carries only the raw TLS state, so the two
// have to be joined here. Entries expire: a connection that has been idle for a
// while is not evidence about the next handshake from the same address.
type tlsSeen struct {
	mu      sync.Mutex
	entries map[string]tlsNote
}

type tlsNote struct {
	fp   string
	seen time.Time
}

const (
	tlsNoteTTL   = 2 * time.Minute
	tlsNoteMax   = 4096
	tlsNoteSweep = time.Minute
)

var handshakes = &tlsSeen{entries: map[string]tlsNote{}}

// NoteTLS records the fingerprint of a completed handshake for addr.
func NoteTLS(addr, fp string) {
	if addr == "" || fp == "" {
		return
	}
	handshakes.mu.Lock()
	defer handshakes.mu.Unlock()
	now := time.Now()
	if len(handshakes.entries) >= tlsNoteMax {
		for k, v := range handshakes.entries {
			if now.Sub(v.seen) > tlsNoteTTL {
				delete(handshakes.entries, k)
			}
		}
		if len(handshakes.entries) >= tlsNoteMax {
			handshakes.entries = map[string]tlsNote{} // a flood is not worth the memory
		}
	}
	handshakes.entries[addr] = tlsNote{fp: fp, seen: now}
}

// LookupTLS returns the fingerprint for a request's connection, or "".
func LookupTLS(addr string) string {
	handshakes.mu.Lock()
	defer handshakes.mu.Unlock()
	e, ok := handshakes.entries[addr]
	if !ok || time.Since(e.seen) > tlsNoteTTL {
		if ok {
			delete(handshakes.entries, addr)
		}
		return ""
	}
	return e.fp
}

// forgetTLS drops a connection's note; tests and the proxy's Close hook use it.
func forgetTLS(addr string) {
	handshakes.mu.Lock()
	defer handshakes.mu.Unlock()
	delete(handshakes.entries, addr)
}
