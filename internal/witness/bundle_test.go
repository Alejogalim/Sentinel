package witness

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A file that disappears between snapshot and verify must be named, not just
// counted in a failed digest. Same for a file that was added afterwards.
func TestCheckSubjectReportsRemovedAndAddedFiles(t *testing.T) {
	subj := Subject{
		Kind: "folder",
		Name: "app",
		Files: []FileHash{
			{Path: "a.ts", SHA256: "111"},
			{Path: "b.ts", SHA256: "222"},
		},
	}
	b, err := New(subj, nil, time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}

	current := Subject{
		Kind: "folder",
		Name: "app",
		Files: []FileHash{
			{Path: "a.ts", SHA256: "111"},
			{Path: "c.ts", SHA256: "333"},
		},
	}
	res := CheckSubject(b, current)
	if res.Digest {
		t.Fatal("digest should differ when files were removed and added")
	}
	want := []string{"b.ts (removed)", "c.ts (new)"}
	if len(res.Changed) != len(want) {
		t.Fatalf("changed = %v, want %v", res.Changed, want)
	}
	for i := range want {
		if res.Changed[i] != want[i] {
			t.Errorf("changed[%d] = %q, want %q", i, res.Changed[i], want[i])
		}
	}
}

// The digest must not depend on walk order, or two runs on the same tree would
// disagree and every verification would fail.
func TestDigestIgnoresOrder(t *testing.T) {
	a := Subject{Kind: "folder", Name: "app", Files: []FileHash{
		{Path: "b", SHA256: "2"}, {Path: "a", SHA256: "1"},
	}}
	b := Subject{Kind: "folder", Name: "app", Files: []FileHash{
		{Path: "a", SHA256: "1"}, {Path: "b", SHA256: "2"},
	}}
	da, err := Digest(a, []string{"z", "y"})
	if err != nil {
		t.Fatal(err)
	}
	db, err := Digest(b, []string{"y", "z"})
	if err != nil {
		t.Fatal(err)
	}
	if da != db {
		t.Errorf("digest depends on order: %s != %s", da, db)
	}
}

// The displayed date must be part of what the digest covers, or editing it
// leaves every check passing while the claim changes.
func TestDigestV2CoversTheDateAndTheClaims(t *testing.T) {
	subj := Subject{Kind: "folder", Name: "app", Files: []FileHash{{Path: "a.ts", SHA256: "00"}}}
	checks := []CanaryCheck{{Value: "markV1", File: "a.ts", Line: 3, Found: true}}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	b, err := NewWith(subj, []string{"markV1"}, checks, []string{"README.md: too large"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if b.DigestAlg != DigestAlgV2 {
		t.Fatalf("alg = %q, want %q", b.DigestAlg, DigestAlgV2)
	}
	if want, _ := expectedDigest(b); want != b.Digest {
		t.Fatal("a fresh bundle does not match its own digest")
	}

	for name, mutate := range map[string]func(*Bundle){
		"created":      func(x *Bundle) { x.Created = "2025-01-01T00:00:00Z" },
		"notes":        func(x *Bundle) { x.Notes = nil },
		"canary check": func(x *Bundle) { x.CanaryChecks[0].Found = false },
		"canary value": func(x *Bundle) { x.Canaries[0] = "other" },
		"file hash":    func(x *Bundle) { x.Subject.Files[0].SHA256 = "ff" },
	} {
		edited := b
		edited.Subject = Subject{Kind: b.Subject.Kind, Name: b.Subject.Name, Files: append([]FileHash(nil), b.Subject.Files...)}
		edited.Canaries = append([]string(nil), b.Canaries...)
		edited.CanaryChecks = append([]CanaryCheck(nil), b.CanaryChecks...)
		edited.Notes = append([]string(nil), b.Notes...)
		mutate(&edited)
		if got, _ := expectedDigest(edited); got == b.Digest {
			t.Errorf("editing %s left the digest unchanged", name)
		}
	}
}

// An old bundle has no alg and must keep verifying under the old rule.
func TestLegacyDigestStillVerifies(t *testing.T) {
	subj := Subject{Kind: "folder", Name: "app", Files: []FileHash{{Path: "a.ts", SHA256: "00"}}}
	old, err := Digest(subj, []string{"markV1"})
	if err != nil {
		t.Fatal(err)
	}
	b := Bundle{V: 1, Subject: subj, Canaries: []string{"markV1"}, Created: "2026-01-01T00:00:00Z", Digest: old}
	res := CheckSubject(b, subj)
	if !res.Digest {
		t.Fatalf("legacy bundle did not verify: %+v", res.Problems)
	}
}

// A wrong clock is a warning, not a failure: the stamp is still real.
func TestVerifyFlagsADateThatDisagreesWithTheStamp(t *testing.T) {
	subj := Subject{Kind: "folder", Name: "app", Files: []FileHash{{Path: "a.ts", SHA256: "00"}}}
	b, err := NewWith(subj, nil, nil, nil, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	b.TSA = &TSA{URL: "http://timestamp.digicert.com", Token: "x", GenTime: "2026-12-08T10:00:00Z"}
	res := Verify(context.Background(), b, subj)
	found := false
	for _, p := range res.Problems {
		if strings.Contains(p, "claimed date") {
			found = true
		}
	}
	if !found {
		t.Fatalf("problems = %v, want the claimed-vs-attested warning", res.Problems)
	}
}
