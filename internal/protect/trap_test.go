package protect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/maze"
)

// newKey makes a throwaway signing key for a test. The real key comes from
// maze.LoadOrCreateKey and never leaves the data dir.
func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

// fixedNow pins the rotation so the trap file's bytes are comparable.
func fixedNow() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) }

// draftTrap is the ordinary draft: templates, a valid prefix, canaries.
func draftTrap(t *testing.T, prefix string) TrapFile {
	t.Helper()
	app := App{ID: 7, Name: "Tradequote", Kind: "folder"}
	s := Settings{TrapPrefix: prefix}
	tf, problems, err := DraftTrap(context.Background(), nil, app, s, []string{"ledgerAliasV7", "tenantCursor9", "TT-8841-Q"}, fixedNow())
	if err != nil {
		t.Fatalf("DraftTrap: %v", err)
	}
	for _, p := range problems {
		if p.Severity == maze.SeverityBlock {
			t.Fatalf("DraftTrap blocked: %s (%s)", p.Detail, p.Rule)
		}
	}
	return tf
}

// TestDraftTrapDecoysBelowPrefix is the rule the middleware depends on: every
// decoy it serves is inside the prefix it answers.
func TestDraftTrapDecoysBelowPrefix(t *testing.T) {
	tf := draftTrap(t, "/legacy-export")
	if tf.V != 1 {
		t.Fatalf("V = %d, want 1", tf.V)
	}
	if tf.Prefix != "/legacy-export" {
		t.Fatalf("Prefix = %q", tf.Prefix)
	}
	if tf.App != "Tradequote" {
		t.Fatalf("App = %q", tf.App)
	}
	if tf.Rotation != "2026-12-08" {
		t.Fatalf("Rotation = %q, want 2026-12-08", tf.Rotation)
	}
	if len(tf.Decoys) == 0 {
		t.Fatal("DraftTrap produced no decoys")
	}
	for _, d := range tf.Decoys {
		if !underPrefix(d.Route, tf.Prefix) {
			t.Fatalf("decoy %q is not below %q", d.Route, tf.Prefix)
		}
		if d.Canary == "" || !strings.Contains(d.Body, d.Canary) {
			t.Fatalf("decoy %q does not carry its canary", d.Route)
		}
		if len(d.Body) >= 400 {
			t.Fatalf("decoy %q body is %d bytes, want under 400", d.Route, len(d.Body))
		}
	}
}

// TestDraftTrapNeedsPrefixAndCanaries covers the two inputs a trap cannot work
// without: a path to serve and a mark to carry.
func TestDraftTrapNeedsPrefixAndCanaries(t *testing.T) {
	app := App{ID: 7, Name: "Tradequote", Kind: "folder"}
	if _, _, err := DraftTrap(context.Background(), nil, app, Settings{}, []string{"x"}, fixedNow()); err == nil {
		t.Fatal("DraftTrap with no prefix = nil error")
	}
	if _, _, err := DraftTrap(context.Background(), nil, app, Settings{TrapPrefix: "/Legacy Export"}, []string{"x"}, fixedNow()); err == nil {
		t.Fatal("DraftTrap with an unusable prefix = nil error")
	}
	if _, _, err := DraftTrap(context.Background(), nil, app, Settings{TrapPrefix: "/legacy-export"}, nil, fixedNow()); err == nil {
		t.Fatal("DraftTrap with no canaries = nil error")
	}
}

// TestWriteReadTrapRoundTrip is the publish path: the bytes written are the bytes
// signed, the reader verifies them, and the file is where the middleware looks.
func TestWriteReadTrapRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	root := t.TempDir()
	tf := draftTrap(t, "/legacy-export")

	path, err := WriteTrap(root, tf, priv)
	if err != nil {
		t.Fatalf("WriteTrap: %v", err)
	}
	if want := filepath.Join(root, TrapDir, TrapFileName); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
	if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf(".sentinel mode = %v (%v), want 0755", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("trap.json mode = %v (%v), want 0644", st.Mode().Perm(), err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read trap.json: %v", err)
	}
	if !strings.HasSuffix(string(raw), "}\n") {
		t.Fatal("trap.json does not end with the canonical trailing newline")
	}
	sigRaw, err := os.ReadFile(path + ".sig")
	if err != nil {
		t.Fatalf("read trap.json.sig: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigRaw)))
	if err != nil {
		t.Fatalf("signature is not base64: %v", err)
	}
	if !ed25519.Verify(pub, raw, sig) {
		t.Fatal("the signature does not cover the exact file bytes")
	}

	got, err := ReadTrap(root, pub)
	if err != nil {
		t.Fatalf("ReadTrap: %v", err)
	}
	if got.V != tf.V || got.App != tf.App || got.Prefix != tf.Prefix || got.Rotation != tf.Rotation {
		t.Fatalf("ReadTrap = %+v, want %+v", got, tf)
	}
	if len(got.Decoys) != len(tf.Decoys) {
		t.Fatalf("decoys = %d, want %d", len(got.Decoys), len(tf.Decoys))
	}
}

// TestReadTrapTampered covers every way the content can fail to verify: an edited
// body, a swapped signature, a missing signature and a missing file all have to
// be errors, because the middleware's answer to all of them is 404.
func TestReadTrapTampered(t *testing.T) {
	pub, priv := newKey(t)
	_, other := newKey(t)

	write := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		if _, err := WriteTrap(root, draftTrap(t, "/legacy-export"), priv); err != nil {
			t.Fatalf("WriteTrap: %v", err)
		}
		return root
	}

	t.Run("edited body", func(t *testing.T) {
		root := write(t)
		path := TrapPath(root)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		edited := strings.Replace(string(raw), "ledger-v7", "ledger-v8", 1)
		if edited == string(raw) {
			t.Fatal("the fixture does not contain the text the test edits")
		}
		if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := ReadTrap(root, pub); err == nil {
			t.Fatal("ReadTrap accepted edited content")
		}
	})
	t.Run("signature from another key", func(t *testing.T) {
		root := write(t)
		raw, err := os.ReadFile(TrapPath(root))
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(other, raw))
		if err := os.WriteFile(TrapPath(root)+".sig", []byte(sig), 0o644); err != nil {
			t.Fatalf("write sig: %v", err)
		}
		if _, err := ReadTrap(root, pub); err == nil {
			t.Fatal("ReadTrap accepted a signature from a different key")
		}
	})
	t.Run("missing signature", func(t *testing.T) {
		root := write(t)
		if err := os.Remove(TrapPath(root) + ".sig"); err != nil {
			t.Fatalf("remove sig: %v", err)
		}
		if _, err := ReadTrap(root, pub); err == nil {
			t.Fatal("ReadTrap accepted a trap with no signature")
		}
	})
	t.Run("missing file", func(t *testing.T) {
		root := t.TempDir()
		if _, err := ReadTrap(root, pub); err == nil {
			t.Fatal("ReadTrap accepted a missing trap file")
		}
	})
	t.Run("unusable key", func(t *testing.T) {
		root := write(t)
		if _, err := ReadTrap(root, pub[:8]); err == nil {
			t.Fatal("ReadTrap accepted an 8-byte public key")
		}
	})
}

// TestWriteTrapRefusesBadContent covers the two inputs WriteTrap will not sign:
// a decoy outside the prefix and a key of the wrong size.
func TestWriteTrapRefusesBadContent(t *testing.T) {
	_, priv := newKey(t)
	root := t.TempDir()

	bad := TrapFile{V: 1, App: "Tradequote", Prefix: "/legacy-export", Rotation: "2026-12-08",
		Decoys: []maze.Decoy{{Route: "/api/elsewhere", Kind: maze.DecoyEndpoint, Body: "{}", Canary: "x"}}}
	if _, err := WriteTrap(root, bad, priv); err == nil {
		t.Fatal("WriteTrap signed a decoy outside the prefix")
	}
	bad.Decoys[0].Route = "/legacy-export/ok"
	if _, err := WriteTrap(root, bad, priv[:8]); err == nil {
		t.Fatal("WriteTrap accepted a short key")
	}
	v2 := TrapFile{V: 2, App: "x", Prefix: "/legacy-export"}
	if _, err := WriteTrap(root, v2, priv); err == nil {
		t.Fatal("WriteTrap accepted v=2")
	}
}

// TestTrapPrefixForStable is what makes a prefix usable: the same app gets the
// same path twice, and two apps do not collide on one path by accident.
func TestTrapPrefixForStable(t *testing.T) {
	app := App{ID: 12, Name: "Tradequote"}
	one := TrapPrefixFor(app, nil)
	two := TrapPrefixFor(app, nil)
	if one != two {
		t.Fatalf("prefix moved: %q then %q", one, two)
	}
	if !ValidTrapPrefix(one) {
		t.Fatalf("prefix %q is not the contract's shape", one)
	}
	other := TrapPrefixFor(App{ID: 13, Name: "Tradequote"}, nil)
	other = TrapPrefixFor(App{ID: 13, Name: "Nightquote"}, nil)
	if !ValidTrapPrefix(other) {
		t.Fatalf("prefix %q is not the contract's shape", other)
	}
}

// TestTrapPrefixAvoidsRealRoutes is the collision rule: a prefix may never equal
// or sit under a real route, and no real route may sit under it.
func TestTrapPrefixAvoidsRealRoutes(t *testing.T) {
	real := []string{"/api/materials", "/api/quotes", "/api/quotes/preview", "/healthz"}
	for _, word := range trapPrefixWords {
		for _, candidate := range []string{"/" + word, "/api/" + word} {
			app := App{ID: 3, Name: "Tradequote"}
			got := TrapPrefixFor(app, append(real, candidate))
			if got == candidate {
				t.Fatalf("TrapPrefixFor returned the real route %q", got)
			}
			for _, r := range real {
				if got == r || strings.HasPrefix(got, r+"/") || strings.HasPrefix(r, got+"/") {
					t.Fatalf("prefix %q collides with the real route %q", got, r)
				}
			}
			if !ValidTrapPrefix(got) {
				t.Fatalf("prefix %q is not the contract's shape", got)
			}
		}
	}
}

// TestTrapPrefixUnderAPI is the plausible case: an app with /api routes gets a
// prefix that reads like one of them.
func TestTrapPrefixUnderAPI(t *testing.T) {
	app := App{ID: 4, Name: "Tradequote"}
	got := TrapPrefixFor(app, []string{"/api/materials"})
	if !strings.HasPrefix(got, "/api/") {
		t.Fatalf("prefix = %q, want one under /api", got)
	}
	if !ValidTrapPrefix(got) {
		t.Fatalf("prefix %q is not the contract's shape", got)
	}
}

// TestTrapPrefixAlphabet is the contract's promise: lowercase, digits, slash and
// dash only, and a leading slash.
func TestTrapPrefixAlphabet(t *testing.T) {
	for id := int64(0); id < 40; id++ {
		app := App{ID: id, Name: "App " + string(rune('a'+id%26))}
		got := TrapPrefixFor(app, nil)
		if !ValidTrapPrefix(got) {
			t.Fatalf("prefix for app %d = %q, outside [a-z0-9/-]", id, got)
		}
		for i := range len(got) {
			c := got[i]
			ok := c == '/' || c == '-' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if !ok {
				t.Fatalf("prefix %q carries %q", got, c)
			}
		}
	}
}

// TestTrapBytesCanonical pins the signed form: indented JSON with one trailing
// newline. A writer and a reader that disagree here would never verify.
func TestTrapBytesCanonical(t *testing.T) {
	tf := TrapFile{V: 1, App: "Tradequote", Prefix: "/legacy-export", Rotation: "2026-12-08"}
	raw, err := trapBytes(tf)
	if err != nil {
		t.Fatalf("trapBytes: %v", err)
	}
	var back TrapFile
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := "{\n  \"v\": 1,\n  \"app\": \"Tradequote\",\n"
	if !strings.HasPrefix(string(raw), want) {
		t.Fatalf("trap bytes are not indented JSON:\n%s", raw)
	}
	if !strings.HasSuffix(string(raw), "}\n") {
		t.Fatalf("trap bytes do not end with one newline:\n%q", string(raw[len(raw)-4:]))
	}
}
