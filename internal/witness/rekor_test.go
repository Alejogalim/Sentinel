package witness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// freshBundle builds a bundle whose digest is unique per run, so each live test
// run logs one new entry instead of replaying someone else's.
func freshBundle(t *testing.T) Bundle {
	t.Helper()
	sum := sha256.Sum256([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	b, err := New(Subject{
		Kind:  "folder",
		Name:  "tradequote",
		Files: []FileHash{{Path: "app.js", SHA256: hex.EncodeToString(sum[:])}},
	}, []string{"resolveTenantLedgerAliasV7"}, time.Now())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

// offline reports whether err is a connection problem, which means the test
// should skip rather than fail: `go test ./...` must stay green without network.
func offline(err error) bool {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func TestRekorPublishAndVerify(t *testing.T) {
	t.Setenv("SENTINEL_DB", filepath.Join(t.TempDir(), "sentinel.db"))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	b := freshBundle(t)
	entry, err := Publish(ctx, b)
	if err != nil {
		if offline(err) {
			t.Skipf("rekor unreachable: %v", err)
		}
		t.Fatalf("Publish: %v", err)
	}
	t.Logf("rekor uuid %s logIndex %d", entry.UUID, entry.LogIndex)

	if entry.UUID == "" {
		t.Fatal("Publish returned no uuid")
	}
	if entry.LogIndex <= 0 {
		t.Fatalf("logIndex = %d, want a positive index", entry.LogIndex)
	}
	if !json.Valid(entry.InclusionProof) {
		t.Fatalf("inclusion proof is not valid JSON: %q", entry.InclusionProof)
	}
	var proof inclusionProof
	if err := json.Unmarshal(entry.InclusionProof, &proof); err != nil {
		t.Fatalf("decode inclusion proof: %v", err)
	}
	if len(proof.Hashes) == 0 || proof.TreeSize <= 0 || proof.RootHash == "" {
		t.Fatalf("inclusion proof is incomplete: %+v", proof)
	}

	b.Rekor = &entry
	ok, problems := VerifyRekor(ctx, b)
	if !ok {
		t.Fatalf("VerifyRekor = false, problems %v", problems)
	}

	// Republishing the same digest must adopt the existing entry, not log a
	// second one: the log is append-only and content-addressed.
	again, err := Publish(ctx, b)
	if err != nil {
		t.Fatalf("Publish again: %v", err)
	}
	if again.UUID != entry.UUID {
		t.Fatalf("republished uuid = %s, want %s", again.UUID, entry.UUID)
	}

	// Tampering with the digest after the fact is exactly what the log exists to
	// catch: the entry still names the old digest.
	tampered := b
	tampered.Digest = flipDigest(t, b.Digest)
	ok, problems = VerifyRekor(ctx, tampered)
	if ok {
		t.Fatal("VerifyRekor passed a tampered digest")
	}
	if len(problems) == 0 {
		t.Fatal("VerifyRekor reported no problems for a tampered digest")
	}
	if !hasProblem(problems, "does not attest this bundle's digest") {
		t.Fatalf("problems = %v, want one naming the digest mismatch", problems)
	}
	t.Logf("tampered digest problems: %v", problems)
}

func TestRekorVerifyWithoutEntry(t *testing.T) {
	b, err := New(Subject{
		Kind:  "folder",
		Name:  "shop",
		Files: []FileHash{{Path: "main.js", SHA256: strings.Repeat("a", 64)}},
	}, nil, time.Now())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ok, problems := VerifyRekor(context.Background(), b)
	if ok {
		t.Fatal("VerifyRekor passed a bundle with no entry")
	}
	if len(problems) != 1 || problems[0] != "no rekor entry" {
		t.Fatalf("problems = %v, want exactly \"no rekor entry\"", problems)
	}

	// An entry without a uuid is the same case, not a network call.
	b.Rekor = &Rekor{}
	if ok, problems = VerifyRekor(context.Background(), b); ok || len(problems) != 1 || problems[0] != "no rekor entry" {
		t.Fatalf("problems = %v, want exactly \"no rekor entry\"", problems)
	}
}

func flipDigest(t *testing.T, digest string) string {
	t.Helper()
	if len(digest) < 2 {
		t.Fatalf("digest %q is too short to tamper with", digest)
	}
	first := "0"
	if digest[0] == '0' {
		first = "1"
	}
	return first + digest[1:]
}

func hasProblem(problems []string, want string) bool {
	for _, p := range problems {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}
