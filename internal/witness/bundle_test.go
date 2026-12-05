package witness

import (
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
