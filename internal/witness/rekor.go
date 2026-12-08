package witness

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// RekorURL is the public Rekor transparency log. It is the single place to
// point at another log, or at a test double.
const RekorURL = "https://rekor.sigstore.dev/api/v1/log/entries"

// rekorTimeout bounds each log call: verification is user-facing and must not
// hang on a stalled connection.
const rekorTimeout = 20 * time.Second

var rekorHTTP = &http.Client{Timeout: rekorTimeout}

// hashedRekordEntry is the entry we submit. Rekor canonicalises it before
// logging, so the body we verify later is the server's form, not ours.
type hashedRekordEntry struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Spec       hashedRekordSpec `json:"spec"`
}

type hashedRekordSpec struct {
	Data      hashedRekordData      `json:"data"`
	Signature hashedRekordSignature `json:"signature"`
}

type hashedRekordData struct {
	Hash hashedRekordHash `json:"hash"`
}

type hashedRekordHash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type hashedRekordSignature struct {
	Content   string                `json:"content"`
	PublicKey hashedRekordPublicKey `json:"publicKey"`
}

type hashedRekordPublicKey struct {
	Content string `json:"content"`
}

// logEntry is what both POST and GET return for one entry, minus the proof,
// which stays raw so the bundle stores exactly what the log said.
type logEntry struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogID          string `json:"logID"`
	LogIndex       int64  `json:"logIndex"`
	Verification   struct {
		InclusionProof       json.RawMessage `json:"inclusionProof"`
		SignedEntryTimestamp string          `json:"signedEntryTimestamp"`
	} `json:"verification"`
}

// inclusionProof is Rekor's audit path for one leaf (RFC 6962 shape).
type inclusionProof struct {
	Checkpoint string   `json:"checkpoint"`
	Hashes     []string `json:"hashes"`
	LogIndex   int64    `json:"logIndex"`
	RootHash   string   `json:"rootHash"`
	TreeSize   int64    `json:"treeSize"`
}

// Publish writes the bundle digest to Rekor and returns the handle to store in
// Bundle.Rekor.
//
// The entry is a hashedrekord whose artifact hash is SHA-512 of the 32-byte
// digest, not the digest itself. Rekor checks Ed25519 keys with Ed25519ph only
// and answers "unsupported hash algorithm: SHA-256 not in [SHA-512]" to the
// obvious form before logging anything. The signature still covers the digest
// bytes (via that pre-hash), so the entry attests to them and VerifyRekor
// re-derives them; only the algorithm name in the entry differs from the
// bundle's sha256.
func Publish(ctx context.Context, b Bundle) (Rekor, error) {
	digest, err := digestBytes(b.Digest)
	if err != nil {
		return Rekor{}, err
	}

	// The key is created here, on first publish, and never leaves the machine.
	priv, err := LoadOrCreateKey()
	if err != nil {
		return Rekor{}, err
	}
	pubPEM := PublicKeyPEM(priv)
	if pubPEM == nil {
		return Rekor{}, errors.New("witness: cannot encode witness public key")
	}

	// Ed25519ph: Rekor pre-hashes with SHA-512, so sign the pre-hash.
	prehash := sha512.Sum512(digest)
	sig, err := priv.Sign(rand.Reader, prehash[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		return Rekor{}, fmt.Errorf("witness: sign digest for rekor: %w", err)
	}

	proposed := hashedRekordEntry{
		APIVersion: "0.0.1",
		Kind:       "hashedrekord",
		Spec: hashedRekordSpec{
			Data: hashedRekordData{
				Hash: hashedRekordHash{
					Algorithm: "sha512",
					Value:     hex.EncodeToString(prehash[:]),
				},
			},
			Signature: hashedRekordSignature{
				Content:   base64.StdEncoding.EncodeToString(sig),
				PublicKey: hashedRekordPublicKey{Content: base64.StdEncoding.EncodeToString(pubPEM)},
			},
		},
	}
	payload, err := json.Marshal(proposed)
	if err != nil {
		return Rekor{}, fmt.Errorf("witness: encode rekor entry: %w", err)
	}

	entry, uuid, err := submitEntry(ctx, payload)
	if err != nil {
		return Rekor{}, err
	}

	// Read the entry back: the read endpoint always carries the full audit path
	// (the create answer may omit it), and it is the same shape VerifyRekor sees.
	// A read failure is not fatal -- the entry exists, and its UUID is the proof
	// we need -- but without a proof we cannot promise offline-checkable inclusion.
	if fetched, fetchErr := readEntry(ctx, uuid); fetchErr == nil {
		entry = fetched
	} else if proof, proofErr := entry.proof(); proofErr != nil || len(proof.Hashes) == 0 {
		return Rekor{}, fmt.Errorf("witness: rekor entry %s: %w", uuid, fetchErr)
	}

	proof, err := entry.proof()
	if err != nil {
		return Rekor{}, fmt.Errorf("witness: rekor entry %s has no inclusion proof: %w", uuid, err)
	}
	// Fail loudly here rather than hand out a bundle whose proof never verifies.
	if err := proof.verify(entry.Body); err != nil {
		return Rekor{}, fmt.Errorf("witness: rekor entry %s proof does not verify: %w", uuid, err)
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		return Rekor{}, fmt.Errorf("witness: encode rekor proof: %w", err)
	}

	// Store the entry itself and the public key that signed it. Without these,
	// "check the log" means "come back to the machine that holds the private key
	// and ask it" — which is not a third party verifying anything.
	return Rekor{
		UUID:           uuid,
		LogIndex:       entry.LogIndex,
		LogID:          entry.LogID,
		IntegratedTime: entry.IntegratedTime,
		Body:           entry.Body,
		PublicKey:      string(pubPEM),
		InclusionProof: proofJSON,
	}, nil
}

// VerifyRekor checks the transparency-log half of a bundle: the entry exists at
// the stated log index, its body attests to this digest, it was signed by our
// key, and its audit path reaches the log's root. It needs the network, which is
// expected: the log is the online half of the proof.
func VerifyRekor(ctx context.Context, b Bundle) (bool, []string) {
	if b.Rekor == nil || strings.TrimSpace(b.Rekor.UUID) == "" {
		return false, []string{"no rekor entry"}
	}
	if b.Digest == "" {
		return false, []string{"bundle has no digest"}
	}

	// A bundle that carries the entry and the public key is checkable anywhere,
	// without this machine's private key. That is the point of a public log.
	if b.Rekor.Body != "" && b.Rekor.PublicKey != "" {
		problems := verifyRekorOffline(b)
		// A live read is a cross-check, not a requirement: the log is allowed to
		// be down, and an entry that moved under us is worth reporting but must
		// not turn a sound offline proof into a failure.
		if entry, err := readEntry(ctx, b.Rekor.UUID); err == nil {
			if entry.LogIndex != b.Rekor.LogIndex {
				problems = append(problems, fmt.Sprintf("the live entry is at log index %d, bundle says %d", entry.LogIndex, b.Rekor.LogIndex))
			}
			if entry.Body != b.Rekor.Body {
				problems = append(problems, "the live entry body differs from the one in the bundle")
			}
		}
		return len(problems) == 0, problems
	}

	// Legacy bundle: no stored body or key, so only the local machine can check.
	entry, err := readEntry(ctx, b.Rekor.UUID)
	if err != nil {
		return false, []string{"rekor: cannot read entry: " + err.Error()}
	}

	problems := make([]string, 0, 4)
	if entry.LogIndex != b.Rekor.LogIndex {
		problems = append(problems, fmt.Sprintf("rekor entry is at log index %d, bundle says %d", entry.LogIndex, b.Rekor.LogIndex))
	}
	problems = append(problems, checkEntryBody(b, entry.Body)...)

	// The proof stored in the bundle is what the user carries around, so check
	// it against the body the log serves. The live proof is checked too: a
	// mismatch there means the log's answer moved under us.
	if len(b.Rekor.InclusionProof) == 0 {
		problems = append(problems, "rekor entry has no inclusion proof")
	} else {
		var stored inclusionProof
		if err := json.Unmarshal(b.Rekor.InclusionProof, &stored); err != nil {
			problems = append(problems, "rekor inclusion proof is not valid JSON")
		} else if err := stored.verify(entry.Body); err != nil {
			problems = append(problems, "rekor inclusion proof: "+err.Error())
		}
	}
	if live, err := entry.proof(); err == nil {
		if err := live.verify(entry.Body); err != nil {
			problems = append(problems, "rekor log inclusion proof: "+err.Error())
		}
	}

	return len(problems) == 0, problems
}

// digestBytes decodes the hex digest a bundle carries.
func digestBytes(digest string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(digest))
	if err != nil {
		return nil, fmt.Errorf("witness: bundle digest is not hex: %w", err)
	}
	if len(raw) != sha256.Size {
		return nil, fmt.Errorf("witness: bundle digest is %d bytes, want %d", len(raw), sha256.Size)
	}
	return raw, nil
}

// checkEntryBody proves the logged body is a hashedrekord for b.Digest signed by
// our key (the local one, or the key the bundle names). Every problem names the
// field, so the UI can say what changed.
func checkEntryBody(b Bundle, encoded string) []string {
	// The legacy path has no stored key: use the local one, as it always did.
	pubPEM := b.Rekor.PublicKey
	return checkEntryBodyWithKey(b, encoded, pubPEM)
}

// checkEntryBodyWithKey is checkEntryBody against an explicit public key, so a
// bundle can be checked on a machine that never held the private key. An empty
// PEM falls back to the local key file, which is what older bundles need.
func checkEntryBodyWithKey(b Bundle, encoded, pubPEM string) []string {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return []string{"rekor entry body is not base64"}
	}
	var entry hashedRekordEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return []string{"rekor entry body is not JSON"}
	}
	if entry.Kind != "hashedrekord" {
		return []string{fmt.Sprintf("rekor entry is a %q, want hashedrekord", entry.Kind)}
	}

	digest, err := digestBytes(b.Digest)
	if err != nil {
		return []string{err.Error()}
	}
	prehash := sha512.Sum512(digest)

	problems := []string{}
	if entry.Spec.Data.Hash.Algorithm != "sha512" {
		problems = append(problems, fmt.Sprintf("rekor entry hash algorithm is %q, want sha512", entry.Spec.Data.Hash.Algorithm))
	} else if !strings.EqualFold(entry.Spec.Data.Hash.Value, hex.EncodeToString(prehash[:])) {
		problems = append(problems, "rekor entry does not attest this bundle's digest")
	}

	sig, err := base64.StdEncoding.DecodeString(entry.Spec.Signature.Content)
	if err != nil {
		problems = append(problems, "rekor entry signature is not base64")
	}
	keyPEM, err := base64.StdEncoding.DecodeString(entry.Spec.Signature.PublicKey.Content)
	if err != nil {
		problems = append(problems, "rekor entry public key is not base64")
	}

	// Compare against the key that is supposed to have signed: the one the
	// bundle names, or — for a bundle written before that field existed — the
	// local key.
	var pub ed25519.PublicKey
	if strings.TrimSpace(pubPEM) != "" {
		parsed, perr := parseWitnessPublicKey([]byte(pubPEM))
		if perr != nil {
			problems = append(problems, "rekor entry public key in the bundle is unreadable: "+perr.Error())
			return problems
		}
		if !bytes.Equal(keyPEM, []byte(pubPEM)) {
			problems = append(problems, "rekor entry was signed by a different key than the one the bundle names")
		}
		pub = parsed
	} else {
		priv, err := loadKey()
		if err != nil {
			problems = append(problems, "cannot check the rekor signature without the witness key: "+err.Error())
			return problems
		}
		pub = priv.Public().(ed25519.PublicKey)
		if !bytes.Equal(keyPEM, PublicKeyPEM(priv)) {
			problems = append(problems, "rekor entry was signed by a different key")
		}
	}
	if len(sig) > 0 && pub != nil {
		if err := ed25519.VerifyWithOptions(pub, prehash[:], sig, &ed25519.Options{Hash: crypto.SHA512}); err != nil {
			problems = append(problems, "rekor entry signature does not match the bundle digest")
		}
	}
	return problems
}

// proof decodes the raw inclusion proof of a log entry.
func (e logEntry) proof() (inclusionProof, error) {
	var p inclusionProof
	if len(e.Verification.InclusionProof) == 0 || string(e.Verification.InclusionProof) == "null" {
		return p, errors.New("no inclusion proof")
	}
	if err := json.Unmarshal(e.Verification.InclusionProof, &p); err != nil {
		return p, fmt.Errorf("inclusion proof: %w", err)
	}
	return p, nil
}

// verify folds the audit path over the entry body and compares the result with
// the stated root (RFC 9162 §2.1.3.2). A valid path means the log had committed
// to this entry by treeSize, not just that it can still serve it.
func (p inclusionProof) verify(body string) error {
	bodyBytes, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return errors.New("entry body is not base64")
	}
	if p.TreeSize <= 0 {
		return errors.New("tree size is missing")
	}
	if p.LogIndex < 0 || p.LogIndex >= p.TreeSize {
		return fmt.Errorf("leaf %d is outside a tree of %d", p.LogIndex, p.TreeSize)
	}
	if p.RootHash == "" {
		return errors.New("root hash is missing")
	}
	path, err := decodeHashes(p.Hashes)
	if err != nil {
		return err
	}

	root, err := merkleRoot(leafHash(bodyBytes), p.LogIndex, p.TreeSize, path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(root), p.RootHash) {
		return errors.New("audit path does not reach the stated root hash")
	}
	if p.Checkpoint != "" {
		if err := checkCheckpoint(p.Checkpoint, p.TreeSize, root); err != nil {
			return err
		}
	}
	return nil
}

// merkleRoot is the iterative RFC 9162 path fold: fn/sn track the leaf's
// position and the last index at that level.
func merkleRoot(leaf []byte, index, size int64, path [][]byte) ([]byte, error) {
	node := leaf
	fn, sn := index, size-1
	for _, sibling := range path {
		if sn == 0 {
			return nil, errors.New("audit path is longer than the tree")
		}
		if fn%2 == 1 || fn == sn {
			node = nodeHash(sibling, node)
			for fn%2 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			node = nodeHash(node, sibling)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil, errors.New("audit path is too short for the tree size")
	}
	return node, nil
}

// leafHash and nodeHash are RFC 6962 domain-separated hashes.
func leafHash(body []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(body)
	return h.Sum(nil)
}

func nodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// decodeHashes turns the proof's hex siblings into raw hashes.
func decodeHashes(hashes []string) ([][]byte, error) {
	out := make([][]byte, len(hashes))
	for i, h := range hashes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("audit path hash %d is not a sha256 hash", i)
		}
		out[i] = b
	}
	return out, nil
}

// checkCheckpoint ties the audit path to the log's signed tree head. We do not
// verify the signature on the tree head itself (that needs Rekor's log key);
// the path is the part that commits to our entry, and HTTPS carries the rest.
func checkCheckpoint(cp string, size int64, root []byte) error {
	lines := strings.Split(cp, "\n")
	if len(lines) < 3 {
		return errors.New("malformed checkpoint")
	}
	treeSize, err := strconv.ParseInt(strings.TrimSpace(lines[1]), 10, 64)
	if err != nil {
		return errors.New("checkpoint tree size is not a number")
	}
	if treeSize != size {
		return fmt.Errorf("checkpoint tree size %d does not match proof size %d", treeSize, size)
	}
	cpRoot, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[2]))
	if err != nil || !bytes.Equal(cpRoot, root) {
		return errors.New("checkpoint root does not match proof root")
	}
	return nil
}

// submitEntry POSTs one entry. A 409 means the identical digest is already
// logged, which is the log working as intended: adopt that UUID.
func submitEntry(ctx context.Context, payload []byte) (logEntry, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, RekorURL, bytes.NewReader(payload))
	if err != nil {
		return logEntry{}, "", fmt.Errorf("witness: build rekor request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := rekorHTTP.Do(req)
	if err != nil {
		return logEntry{}, "", fmt.Errorf("witness: post rekor entry: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return logEntry{}, "", fmt.Errorf("witness: read rekor response: %w", err)
	}

	if resp.StatusCode == http.StatusConflict {
		uuid := path.Base(strings.TrimSpace(resp.Header.Get("Location")))
		if uuid == "" || uuid == "." || uuid == "/" {
			return logEntry{}, "", fmt.Errorf("witness: rekor already has this entry but named no uuid: %s", strings.TrimSpace(string(body)))
		}
		return logEntry{}, uuid, nil
	}
	if resp.StatusCode/100 != 2 {
		return logEntry{}, "", fmt.Errorf("witness: rekor rejected entry (%s): %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var entries map[string]logEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return logEntry{}, "", fmt.Errorf("witness: decode rekor response: %w", err)
	}
	if len(entries) != 1 {
		return logEntry{}, "", fmt.Errorf("witness: rekor returned %d entries, want 1", len(entries))
	}
	for uuid, entry := range entries {
		return entry, uuid, nil
	}
	return logEntry{}, "", errors.New("witness: rekor returned no entry")
}

// readEntry fetches one entry by UUID.
func readEntry(ctx context.Context, uuid string) (logEntry, error) {
	if strings.TrimSpace(uuid) == "" {
		return logEntry{}, errors.New("empty rekor uuid")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, RekorURL+"/"+url.PathEscape(uuid), nil)
	if err != nil {
		return logEntry{}, fmt.Errorf("witness: build rekor request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := rekorHTTP.Do(req)
	if err != nil {
		return logEntry{}, fmt.Errorf("witness: get rekor entry: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return logEntry{}, fmt.Errorf("witness: read rekor response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return logEntry{}, fmt.Errorf("rekor has no entry %s", uuid)
	}
	if resp.StatusCode/100 != 2 {
		return logEntry{}, fmt.Errorf("witness: rekor read failed (%s): %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var entries map[string]logEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return logEntry{}, fmt.Errorf("witness: decode rekor response: %w", err)
	}
	entry, ok := entries[uuid]
	if !ok {
		if len(entries) == 1 {
			for _, only := range entries {
				return only, nil
			}
		}
		return logEntry{}, fmt.Errorf("rekor response has no entry %s", uuid)
	}
	return entry, nil
}

// verifyRekorOffline checks the log half from the bundle alone: the entry body
// attests to this digest, it was signed by the key the bundle names, its audit
// path reaches the checkpoint's root, and the checkpoint itself is signed by
// the log whose key is compiled in.
func verifyRekorOffline(b Bundle) []string {
	var problems []string

	problems = append(problems, checkEntryBodyWithKey(b, b.Rekor.Body, b.Rekor.PublicKey)...)

	if len(b.Rekor.InclusionProof) == 0 {
		return append(problems, "rekor entry has no inclusion proof")
	}
	var proof inclusionProof
	if err := json.Unmarshal(b.Rekor.InclusionProof, &proof); err != nil {
		return append(problems, "rekor inclusion proof is not valid JSON")
	}
	if err := proof.verify(b.Rekor.Body); err != nil {
		problems = append(problems, "rekor inclusion proof: "+err.Error())
	}

	// The proof's root is only meaningful if the log signed it.
	if strings.TrimSpace(proof.Checkpoint) == "" {
		problems = append(problems, "rekor inclusion proof carries no signed checkpoint")
	} else if root, size, err := verifyCheckpoint(proof.Checkpoint); err != nil {
		problems = append(problems, "rekor checkpoint: "+err.Error())
	} else {
		if root != proof.RootHash {
			problems = append(problems, "rekor checkpoint root does not match the inclusion proof")
		}
		if size != proof.TreeSize {
			problems = append(problems, "rekor checkpoint tree size does not match the inclusion proof")
		}
	}
	return problems
}
