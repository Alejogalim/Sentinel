package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// TestSealVerifiesOffline is the whole point of a signed pack: a machine that
// has never heard of Sentinel can hash the files, recompute the digest and check
// the signature from what is inside the zip alone.
func TestSealVerifiesOffline(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	pack, err := Seal(Bundle{
		Kind:    KindLineup,
		AppID:   7,
		AppName: "Tradequote",
		AppURL:  "https://tradequote.example",
		Created: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Claim:   map[string]any{"strength": "proof", "marks": 3},
		Files: []BundleFile{
			{Name: "report.html", Kind: "report", Body: []byte("<html>proof</html>")},
			{Name: "excerpts/1.txt", Kind: "excerpt", Body: []byte(`{"name":"Acme"}`)},
		},
		Chain:       tripwire.ChainReport{OK: true, Lines: 4, Chained: 4},
		Limitations: []string{"an address is a network, not a person"},
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	res, err := Verify(pack.Zip)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.OK || !res.Items || !res.Sig || !res.Chain {
		t.Fatalf("pack does not verify: %+v", res)
	}
	if res.Version != VBundle {
		t.Errorf("version = %d, want %d", res.Version, VBundle)
	}

	// The manifest names the kind and carries the claim, so a reader can quote
	// what was signed without this package's types.
	if pack.Manifest.Kind != KindLineup || !strings.Contains(string(pack.Manifest.Claim), `"strength":"proof"`) {
		t.Errorf("manifest kind/claim = %q / %s", pack.Manifest.Kind, pack.Manifest.Claim)
	}

	// signed.json is the exact digest input: a shell reader can check it with
	// sha256sum, and the digest equals its hash.
	_, files, err := Open(pack.Zip)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	sum := sha256.Sum256(files[signedName])
	if got := hex.EncodeToString(sum[:]); got != pack.Manifest.Digest {
		t.Errorf("sha256(signed.json) = %s, manifest digest = %s", got, pack.Manifest.Digest)
	}
}

// TestSealRefusesPathTraversal: a pack is opened by other people, often by
// scripts that extract it in place.
func TestSealRefusesPathTraversal(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for _, name := range []string{"../outside.txt", "/etc/passwd", "a\\b.txt", "dir/../../x"} {
		if _, err := Seal(Bundle{
			Kind:    KindLineup,
			AppName: "app",
			Files:   []BundleFile{{Name: name, Body: []byte("x")}},
		}); err == nil {
			t.Errorf("Seal accepted %q", name)
		}
	}
}

// TestSealRefusesDuplicateAndEmpty covers the two ways a manifest could be
// ambiguous about which bytes a hash belongs to.
func TestSealRefusesDuplicateAndEmpty(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if _, err := Seal(Bundle{Kind: KindLineup, AppName: "a", Files: []BundleFile{
		{Name: "x.txt", Body: []byte("one")},
		{Name: "x.txt", Body: []byte("two")},
	}}); err == nil {
		t.Error("Seal accepted the same name twice")
	}
	if _, err := Seal(Bundle{Kind: KindLineup, AppName: "a"}); err == nil {
		t.Error("Seal accepted a bundle with no files")
	}
	if _, err := Seal(Bundle{AppName: "a", Files: []BundleFile{{Name: "x", Body: []byte("x")}}}); err == nil {
		t.Error("Seal accepted a bundle with no kind")
	}
}

// TestSealIsReproducible pins the zip timestamps: two seals of the same content
// must not differ by when they ran, or a hash comparison between copies is
// meaningless.
func TestSealIsReproducible(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	b := Bundle{
		Kind:    KindLineup,
		AppName: "a",
		Created: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Files:   []BundleFile{{Name: "x.txt", Body: []byte("one")}},
	}
	first, err := Seal(b)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Zip) != string(second.Zip) {
		t.Error("two seals of identical content produced different archives")
	}
}
