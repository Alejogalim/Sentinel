package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/Alejogalim/sentinel/internal/witness"
)

// VerifyResult is what Verify reports. Each flag is independent so a reader can
// say "the signature is good but a file was swapped" rather than "failed".
type VerifyResult struct {
	OK    bool `json:"ok"`
	Items bool `json:"items"` // every item's bytes hash to what the manifest lists
	Chain bool `json:"chain"` // the signed manifest says the ledger chain verified
	Sig   bool `json:"sig"`   // the manifest digest is signed by the key it names
	// Witness is true when the pack carries no witness bundle, or when the one
	// it carries verifies: the digest still matches its claims, the timestamp is
	// trusted, the log entry is sound, and it predates the pack.
	Witness bool `json:"witness"`

	Version  int    `json:"version"`
	App      string `json:"app,omitempty"`
	Created  string `json:"created,omitempty"`
	Sessions int    `json:"sessions"`

	Problems []string `json:"problems,omitempty"`
}

// Verify checks a pack against itself: the file hashes, the manifest digest,
// and the signature. It needs no network and no Sentinel installation, which is
// the point of shipping a zip.
//
// Chain is reported as the signed manifest recorded it. The pack deliberately
// carries only the ledger lines for the sessions it names, not the whole ledger,
// so the chain cannot be re-walked from the excerpt alone — re-walking it is
// what `tripwire decode` does on the origin machine. The signature is what stops
// the recorded verdict being swapped.
func Verify(zipBytesIn []byte) (VerifyResult, error) {
	m, files, err := Open(zipBytesIn)
	if err != nil {
		return VerifyResult{}, err
	}
	res := VerifyResult{
		Version:  m.V,
		App:      m.App.Name,
		Created:  m.Created,
		Sessions: len(m.Sessions),
		Items:    true,
	}
	if m.V != V {
		res.Problems = append(res.Problems, fmt.Sprintf("pack version %d is not readable by this build (wants %d)", m.V, V))
		res.Items, res.Chain, res.Sig = false, false, false
		return res, nil
	}

	// 1. Every item the manifest lists must be present, unchanged.
	listed := map[string]string{}
	for _, it := range m.Items {
		listed[it.Name] = it.SHA256
		body, ok := files[it.Name]
		if !ok {
			res.Items = false
			res.Problems = append(res.Problems, fmt.Sprintf("%s is listed but missing from the pack", it.Name))
			continue
		}
		sum := sha256.Sum256(body)
		if got := hex.EncodeToString(sum[:]); got != it.SHA256 {
			res.Items = false
			res.Problems = append(res.Problems, fmt.Sprintf("%s does not match its hash", it.Name))
		}
	}
	for name := range files {
		if _, ok := listed[name]; !ok {
			res.Items = false
			res.Problems = append(res.Problems, fmt.Sprintf("%s is in the pack but not listed in the manifest", name))
		}
	}

	// 2. The digest must cover the manifest exactly as it stands.
	digest, err := manifestDigest(m)
	if err != nil {
		return VerifyResult{}, err
	}
	if digest != m.Digest {
		res.Problems = append(res.Problems, "the manifest does not match its own digest")
	}

	// 3. The signature must verify under the key the manifest names.
	pub, err := parsePublicKey(m.Signer.PublicKey)
	if err != nil {
		res.Problems = append(res.Problems, "the manifest's public key is unreadable: "+err.Error())
	} else if m.Signer.Signature == "" {
		res.Problems = append(res.Problems, "the manifest is not signed")
	} else {
		raw, decErr := hex.DecodeString(m.Signer.Signature)
		sum, _ := hex.DecodeString(digest)
		if decErr != nil || !ed25519.Verify(pub, sum, raw) {
			res.Problems = append(res.Problems, "the signature does not match the manifest")
		} else {
			res.Sig = true
		}
	}

	// 4. The witness bundle the pack embeds has to hold up on its own. A bundle
	// can be edited, backdated or unsigned inside an otherwise intact zip, and
	// "the file is listed and hashes" says nothing about any of that.
	//
	// A pack that cites no witness can still be internally consistent, but it
	// cannot show the marks predate the copy. It must not be called verified.
	res.Witness = false
	if m.Witness == nil {
		res.Problems = append(res.Problems, "the pack cites no witness bundle, so it cannot show the marks predate the copy")
	} else if raw, ok := files["witness-bundle.json"]; !ok {
		res.Problems = append(res.Problems, "the pack names a witness bundle but does not include witness-bundle.json")
	} else {
		var b witness.Bundle
		if err := json.Unmarshal(raw, &b); err != nil {
			res.Problems = append(res.Problems, "the embedded witness bundle does not parse")
		} else {
			// The manifest and the embedded file must name the same proof. A
			// signed pack that cites D1 while carrying D2 is internally
			// inconsistent, however well D2 verifies.
			consistent := true
			if m.Witness.Digest != b.Digest {
				consistent = false
				res.Problems = append(res.Problems, "the manifest cites a different proof than the embedded witness bundle")
			}
			if m.Witness.Created != b.Created {
				consistent = false
				res.Problems = append(res.Problems, "the manifest's recorded date differs from the embedded witness bundle")
			}
			if at, ok := witness.AttestedTime(b); ok && m.Witness.AttestedTime != "" && at != m.Witness.AttestedTime {
				consistent = false
				res.Problems = append(res.Problems, "the manifest's attested time differs from the embedded witness bundle")
			}
			if m.Witness.TSA != (b.TSA != nil) || m.Witness.Rekor != (b.Rekor != nil) {
				consistent = false
				res.Problems = append(res.Problems, "the manifest's proof halves differ from the embedded witness bundle")
			}

			if ok, problems := witness.VerifyOffline(b); !ok {
				for _, p := range problems {
					res.Problems = append(res.Problems, "witness bundle: "+p)
				}
			} else if consistent {
				res.Witness = true
			}

			// A mark can only be called witnessed if the cited proof names it.
			// This is the difference between "the copy has your mark" and "your
			// proof shows that mark existed first".
			named := map[string]bool{}
			for _, c := range b.Canaries {
				named[c] = true
			}
			for _, h := range m.Decoded.Hits {
				if h.Canary == "" {
					continue
				}
				if !named[h.Canary] {
					res.Witness = false
					res.Problems = append(res.Problems, "the cited proof does not name the mark "+h.Canary+", so it cannot show that mark came first")
				}
			}
			if b.Subject.Kind == "url" && len(m.Decoded.Hits) > 0 {
				res.Witness = false
				res.Problems = append(res.Problems, "the cited proof is a page record, not a source tree, so it cannot locate planted marks")
			}

			// Chronology: proof that the original existed first is only proof if
			// it is older than the thing it is compared against.
			when := b.When()
			if when != "" && m.Created != "" {
				bt, berr := time.Parse(time.RFC3339, when)
				pt, perr := time.Parse(time.RFC3339, m.Created)
				if berr == nil && perr == nil && bt.After(pt) {
					res.Witness = false
					res.Problems = append(res.Problems, "witness bundle: it was taken after this pack, so it cannot prove the marks came first")
				}
			}
		}
	}

	// 5. The ledger chain verdict is carried, not recomputed (see above).
	res.Chain = m.Chain.OK
	if !m.Chain.OK {
		res.Problems = append(res.Problems, "the watermark ledger did not verify when this pack was built")
	}

	res.OK = res.Items && res.Chain && res.Sig && res.Witness
	return res, nil
}

// manifestDigest recomputes the digest the signer signed: the manifest with its
// signer and digest fields cleared, in the same canonical form Build used.
func manifestDigest(m Manifest) (string, error) {
	unsigned := m
	unsigned.Signer = Signer{}
	unsigned.Digest = ""
	body, err := json.Marshal(unsigned)
	if err != nil {
		return "", fmt.Errorf("evidence: marshal manifest: %w", err)
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// parsePublicKey accepts the PEM the witness key writes.
func parsePublicKey(pemText string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return key, nil
}

// ErrNoSessions is returned by callers that require an attributable pack. The
// builder does not return it: a pack with no sessions is still honest evidence
// that canaries were copied, and refusing to build it would hide the finding.
var ErrNoSessions = errors.New("evidence: no session can be attributed")
