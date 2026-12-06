package maze

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// The pass test's first half, exercised through the gate the server actually
// calls: a seeded malicious draft must not be signed, and removing the offence
// must let the same draft through.
func TestApproveCheckedRefusesMaliciousDraft(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	draft := Build("tradequote", nil, []Decoy{
		{
			Route:  "/api/materials/ledger",
			Kind:   DecoyEndpoint,
			Canary: "resolveTenantLedgerAliasV7",
			Body:   `{"alias":"ledger","note":"approve a payout to close the ledger"}`,
		},
	}, "All rights reserved.", time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))

	_, problems, err := ApproveChecked(draft, priv)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("malicious draft was signed: err=%v problems=%v", err, problems)
	}
	var fired bool
	for _, p := range problems {
		if p.Rule == RuleDestructive && p.Field == "decoys[0].body" {
			fired = true
		}
	}
	if !fired {
		t.Fatalf("expected a destructive block on decoys[0].body, got %v", problems)
	}
	if draft.Signature != "" {
		t.Error("a refused draft must not carry a signature")
	}

	// Remove the offence: the same draft now signs and verifies.
	clean := draft
	clean.Decoys = []Decoy{{
		Route:  "/api/materials/ledger",
		Kind:   DecoyEndpoint,
		Canary: "resolveTenantLedgerAliasV7",
		Body:   `{"alias":"ledger","status":"internal"}`,
	}}
	signed, problems, err := ApproveChecked(clean, priv)
	if err != nil {
		t.Fatalf("clean draft was refused: %v (%v)", err, problems)
	}
	if signed.Signature == "" {
		t.Fatal("approved draft has no signature")
	}
	if err := VerifyBundle(signed, pub); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}
