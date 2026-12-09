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
)

// VerifyResult is what Verify reports. Each flag is independent so a reader can
// say "the signature is good but a file was swapped" rather than "failed".
type VerifyResult struct {
	OK    bool `json:"ok"`
	Items bool `json:"items"` // every item's bytes hash to what the manifest lists
	Chain bool `json:"chain"` // the signed manifest says the ledger chain verified
	Sig   bool `json:"sig"`   // the manifest digest is signed by the key it names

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
	if m.V != V && m.V != VBundle {
		res.Problems = append(res.Problems, fmt.Sprintf("pack version %d is not readable by this build (understands %d and %d)", m.V, V, VBundle))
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
		if name == signedName {
			// The signed manifest is the digest's input, so it cannot list
			// itself; its hash is checked below against the digest.
			continue
		}
		if _, ok := listed[name]; !ok {
			res.Items = false
			res.Problems = append(res.Problems, fmt.Sprintf("%s is in the pack but not listed in the manifest", name))
		}
	}
	if body, ok := files[signedName]; ok {
		if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != m.Digest {
			res.Items = false
			res.Problems = append(res.Problems, signedName+" does not hash to the manifest digest")
		}
	} else if m.V == VBundle {
		res.Items = false
		res.Problems = append(res.Problems, signedName+" is missing from the pack")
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

	// 4. The ledger chain verdict is carried, not recomputed (see above).
	res.Chain = m.Chain.OK
	if !m.Chain.OK {
		res.Problems = append(res.Problems, "the watermark ledger did not verify when this pack was built")
	}

	res.OK = res.Items && res.Chain && res.Sig
	return res, nil
}

// manifestDigest recomputes the digest the signer signed: the manifest with its
// signer and digest fields cleared, in the same canonical form Build used.
func manifestDigest(m Manifest) (string, error) {
	body, err := manifestBytes(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// manifestBytes is the exact byte sequence the signature covers: the manifest
// as JSON with its signer and digest cleared. One function for signing and for
// verifying, so VERIFY.txt can describe it and a reader can reproduce it.
func manifestBytes(m Manifest) ([]byte, error) {
	unsigned := m
	unsigned.Signer = Signer{}
	unsigned.Digest = ""
	body, err := json.Marshal(unsigned)
	if err != nil {
		return nil, fmt.Errorf("evidence: marshal manifest: %w", err)
	}
	return body, nil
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
