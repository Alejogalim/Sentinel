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

	if entry.Body == "" || entry.PublicKey == "" || entry.LogID == "" || entry.IntegratedTime == 0 {
		t.Fatalf("Publish did not store what a third party needs: %+v", entry)
	}

	b.Rekor = &entry
	// The log half must verify from the bundle alone: no private key, no network.
	if problems := verifyRekorOffline(b); len(problems) > 0 {
		t.Fatalf("offline verification failed: %v", problems)
	}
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

// A real checkpoint from the public log: the signature must verify against the
// key compiled in, and the root and size must come back as they were signed.
func TestVerifyCheckpointReadsASignedTreeHead(t *testing.T) {
	note := "rekor.sigstore.dev - 1193050959916656506\n4178374416\ngn3jfKHB2VQOWcJsnPhYDIT0k1aIONRuYD9VONCuh34=\n\n— rekor.sigstore.dev wNI9ajBFAiEAhSrUtM1HfobfguYJg/ZJAHjh6FZXrKlfhdZedDMsjmkCIA7y7ppgxRSdTWsYv8srE2LUYX3EMDJqK3HrYQlWNDZ+\n"
	root, size, err := verifyCheckpoint(note)
	if err != nil {
		t.Fatalf("verifyCheckpoint: %v", err)
	}
	if size != 4178374416 {
		t.Fatalf("tree size = %d, want 4178374416", size)
	}
	if root != "827de37ca1c1d9540e59c26c9cf8580c84f493568838d46e603f5538d0ae877e" {
		// The fixture's root, hex encoded. Pinned so a change to the parser is
		// visible rather than silently re-interpreted.
		t.Fatalf("root = %q", root)
	}

	// The body is what is signed, so editing it must break the signature. (The
	// signer's name is not signed; the pinned key is what identifies the log.)
	if _, _, err := verifyCheckpoint(strings.Replace(note, "4178374416", "4178374417", 1)); err == nil {
		t.Fatal("checkpoint with an edited tree size was accepted")
	}
	if _, _, err := verifyCheckpoint(strings.Replace(note, "gn3jfKHB2VQOWcJsnPhYDIT0k1aIONRuYD9VONCuh34=", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 1)); err == nil {
		t.Fatal("checkpoint with an edited root was accepted")
	}
}
