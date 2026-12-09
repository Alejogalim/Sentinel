package witness

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// TSAURL is the first RFC 3161 authority Witness tries, kept under its old name
// for compatibility. A bundle records the URL that granted its token, so an old
// bundle still says who vouched for it.
const TSAURL = "https://freetsa.org/tsr"

// TSAURLs are the authorities Stamp tries in order; the first that grants a
// token wins. DigiCert and Sectigo are public RFC 3161 services whose tokens
// verify against the operating system's trust store. SENTINEL_TSA_URLS
// (comma-separated) replaces this list, e.g. with a local server for a demo.
var TSAURLs = []string{TSAURL, "http://timestamp.digicert.com", "http://timestamp.sectigo.com"}

// tsaURLs is the authority list for this process: SENTINEL_TSA_URLS if it names
// at least one URL, otherwise TSAURLs.
func tsaURLs() []string {
	var out []string
	for _, u := range strings.Split(os.Getenv("SENTINEL_TSA_URLS"), ",") {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return TSAURLs
	}
	return out
}

const (
	// tsaTimeout bounds one authority's round trip. Each authority gets its own
	// budget, so a slow first one cannot starve the fallbacks.
	tsaTimeout = 20 * time.Second
	// tsaMaxReply is generous for a DER reply (FreeTSA's is ~8 KB) and small
	// enough that a hostile server cannot stream forever.
	tsaMaxReply = 256 << 10
	// tsaFutureSkew is how far ahead of this machine's clock a timestamp may be
	// before it is called a forgery rather than clock drift.
	tsaFutureSkew = 5 * time.Minute
)

// Stamp asks the authority to timestamp a bundle's digest and returns the DER
// reply, base64 encoded as the bundle stores it. The reply is parsed before it
// is returned: a token that does not cover this digest never reaches disk,
// because a bundle is the evidence and a broken token would only be discovered
// months later, at the moment it matters.
//
// What is timestamped: the ASCII of Bundle.Digest, i.e. the 64-character
// lowercase hex string, not the 32 raw digest bytes. Digest is defined as
// "SHA-256 over RFC 8785 canonical subject+canaries", so the hex string is the
// bundle's own name for that content and there is exactly one hex string per
// digest. The RFC 3161 message imprint is therefore SHA-256(hex digest), which
// any third party can reproduce from the bundle file with `openssl ts -verify`
// without knowing our Go types: the proof outlives this program. The raw 32
// bytes would be equally sound, but checking them by hand needs a hex-decode
// step that is easy to get wrong.
//
// No nonce is sent. A nonce proves a reply belongs to the request that is in
// flight, and the bundle keeps no field to remember it, so it could never be
// checked when the bundle is verified later.
func Stamp(ctx context.Context, b Bundle) (TSA, error) {
	if b.Digest == "" {
		return TSA{}, errors.New("stamp: bundle has no digest")
	}
	var failures []string
	for _, endpoint := range tsaURLs() {
		tsa, err := stampAt(ctx, endpoint, b)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		// A token is evidence only if its signing chain can be checked. Verifying
		// here is what stops the product storing a timestamp that its own verifier
		// will call untrusted months later — which is exactly what a DigiCert token
		// did on macOS before the root-store fix.
		trial := b
		trial.TSA = &tsa
		if ok, problems := VerifyTSA(trial); !ok {
			failures = append(failures, endpoint+": token did not verify: "+strings.Join(problems, "; "))
			continue
		}
		return tsa, nil
	}
	return TSA{}, fmt.Errorf("stamp: no authority granted a verifiable timestamp: %s", strings.Join(failures, "; "))
}

// stampAt asks one authority for a token. It makes a single attempt: moving on
// to the next authority is the retry, so one outage never spends the others'
// turns. Every failure names the URL, because the joined error from Stamp is
// what an operator reads.
func stampAt(ctx context.Context, endpoint string, b Bundle) (TSA, error) {
	query, err := timestamp.CreateRequest(strings.NewReader(b.Digest), &timestamp.RequestOptions{
		Hash: crypto.SHA256,
		// Ask for the signing certificate in the token: verification then works
		// from the bundle alone, with no network and no leaf cert of our own.
		Certificates: true,
	})
	if err != nil {
		return TSA{}, fmt.Errorf("%s: build request: %w", endpoint, err)
	}

	ctx, cancel := context.WithTimeout(ctx, tsaTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return TSA{}, fmt.Errorf("%s: %w", endpoint, err)
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return TSA{}, fmt.Errorf("%s: %w", endpoint, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return TSA{}, fmt.Errorf("%s: %s", endpoint, res.Status)
	}
	der, err := io.ReadAll(io.LimitReader(res.Body, tsaMaxReply+1))
	if err != nil {
		return TSA{}, fmt.Errorf("%s: read reply: %w", endpoint, err)
	}
	if int64(len(der)) > tsaMaxReply {
		return TSA{}, fmt.Errorf("%s: reply is larger than %d bytes", endpoint, tsaMaxReply)
	}

	// ParseResponse rejects a non-granted status (anything above 0) and a reply
	// without a timestamp token, so this also proves the status was granted.
	ts, err := timestamp.ParseResponse(der)
	if err != nil {
		return TSA{}, fmt.Errorf("%s: unusable reply: %w", endpoint, err)
	}
	if want := imprint(b.Digest); !bytes.Equal(ts.HashedMessage, want) {
		return TSA{}, fmt.Errorf("%s: answered for a different digest", endpoint)
	}
	anchor := "system-roots"
	if isFreeTSA(endpoint) {
		anchor = "freetsa-embedded"
	}
	return TSA{
		URL:     endpoint,
		Token:   base64.StdEncoding.EncodeToString(der),
		GenTime: ts.Time.UTC().Format(time.RFC3339),
		Anchor:  anchor,
	}, nil
}

// VerifyTSA checks a bundle's RFC 3161 token without touching the network. A
// FreeTSA token is anchored by a root compiled in; a token from any other
// authority is anchored by the operating system's trust store. A token whose PKI
// status is anything but "granted" is rejected while parsing, before anything
// else here runs. It reports every problem it finds rather than the first, so
// the UI can say "the token is fine but the files changed" instead of only one
// thing at a time.
func VerifyTSA(b Bundle) (bool, []string) {
	if b.Digest == "" {
		return false, []string{"bundle has no digest, so there is nothing a timestamp could cover"}
	}
	if b.TSA == nil || b.TSA.Token == "" {
		return false, []string{"bundle has no timestamp"}
	}
	der, err := base64.StdEncoding.DecodeString(b.TSA.Token)
	if err != nil {
		return false, []string{"timestamp token is not valid base64: " + err.Error()}
	}
	ts, err := timestamp.ParseResponse(der)
	if err != nil {
		return false, []string{"timestamp reply is unusable: " + err.Error()}
	}

	var problems []string
	// GenTime is stored in the bundle and is not covered by the proof digest.
	// The token is the authority's statement, so the stored copy must agree with
	// it; otherwise the screen and the evidence pack would quote an edited date.
	if b.TSA.GenTime != "" {
		recorded, rerr := time.Parse(time.RFC3339, b.TSA.GenTime)
		if rerr != nil {
			problems = append(problems, "the bundle's recorded timestamp time is unreadable: "+rerr.Error())
		} else if !recorded.UTC().Truncate(time.Second).Equal(ts.Time.UTC().Truncate(time.Second)) {
			problems = append(problems, "the bundle's recorded timestamp time ("+recorded.UTC().Format(time.RFC3339)+") does not match the token ("+ts.Time.UTC().Format(time.RFC3339)+"): the date was edited after it was stamped")
		}
	}
	if ts.Time.After(time.Now().Add(tsaFutureSkew)) {
		problems = append(problems, "timestamp is dated "+ts.Time.UTC().Format(time.RFC3339)+", in the future")
	}
	// A SHA-1 imprint would still compare unequal below, but saying so directly
	// is the difference between a bug report and a riddle.
	if ts.HashAlgorithm != crypto.SHA256 {
		problems = append(problems, "timestamp uses "+ts.HashAlgorithm.String()+" instead of SHA-256")
	}
	if want := imprint(b.Digest); !bytes.Equal(ts.HashedMessage, want) {
		problems = append(problems, "timestamp covers a different digest than this bundle: the bundle was edited after it was stamped")
	}
	if isFreeTSA(b.TSA.URL) {
		if err := verifyFreeTSA(ts.RawToken, ts.Time); err != nil {
			problems = append(problems, err.Error())
		}
	} else if err := verifyPublicTSA(ts.RawToken, ts.Time, b.TSA.URL); err != nil {
		problems = append(problems, err.Error())
	}
	return len(problems) == 0, problems
}

// tokenTime is the only timestamp a reader should quote: the one inside the
// token the authority signed, not the copy in the bundle's GenTime field.
func tokenTime(token string) (time.Time, error) {
	der, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return time.Time{}, err
	}
	ts, err := timestamp.ParseResponse(der)
	if err != nil {
		return time.Time{}, err
	}
	return ts.Time, nil
}

// isFreeTSA reports whether a bundle's recorded authority is FreeTSA. An empty
// URL is how bundles written before the URL was recorded look, and every one of
// those was stamped by FreeTSA.
func isFreeTSA(endpoint string) bool {
	if endpoint == "" {
		return true
	}
	u, err := url.Parse(endpoint)
	return err == nil && u.Hostname() == "freetsa.org"
}

// verifyPublicTSA checks a token from a public authority (DigiCert, Sectigo) the
// way verifyFreeTSA checks FreeTSA's: the signing chain must reach a root in the
// operating system's trust store, as of the time the authority stamped. Nothing
// is fetched, so this runs offline. The cost is that the machine's trust store
// decides which authorities are believed, which is why a bundle records its URL.
func verifyPublicTSA(der []byte, at time.Time, endpoint string) error {
	host := endpoint
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		host = u.Host
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return fmt.Errorf("timestamp token does not parse: %w", err)
	}
	if len(p7.Certificates) == 0 {
		return fmt.Errorf("timestamp token carries no signing certificate (%s was asked to include one)", host)
	}
	roots, why := systemRoots()
	if roots == nil {
		return fmt.Errorf("no certificate roots to check a %s timestamp against: %s", host, why)
	}
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	err = p7.VerifyWithOpts(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil {
		if why != "" {
			return fmt.Errorf("timestamp is not signed by a trusted timestamp authority: %w (%s)", err, why)
		}
		return fmt.Errorf("timestamp is not signed by a trusted timestamp authority: %w", err)
	}
	return nil
}

// verifyFreeTSA checks the token's signature and that the signing certificate
// chains to the embedded FreeTSA root, at the time the authority claims to have
// stamped: a FreeTSA leaf that has expired since must not invalidate proofs
// made while it was valid, which is the whole point of a timestamp.
func verifyFreeTSA(der []byte, at time.Time) error {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return fmt.Errorf("timestamp token does not parse: %w", err)
	}
	root, tsaCert, err := freeTSA()
	if err != nil {
		return err
	}
	if len(p7.Certificates) == 0 {
		// The library can only check a signature against a certificate the
		// token carries; without one there is nothing to check it with.
		return fmt.Errorf("timestamp token carries no signing certificate (expected one issued to %q)", tsaCert.Subject.Organization)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	err = p7.VerifyWithOpts(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil {
		return fmt.Errorf("timestamp is not signed by FreeTSA: %w", err)
	}
	return nil
}

// imprint is what an RFC 3161 request hashes: the bundle digest as ASCII hex.
func imprint(digest string) []byte {
	sum := sha256.Sum256([]byte(digest))
	return sum[:]
}

var (
	freeTSAOnce  sync.Once
	freeTSARoot  *x509.Certificate
	freeTSALeaf  *x509.Certificate
	freeTSAError error
)

// freeTSA parses the embedded certificates once. Doing it lazily keeps a
// malformed constant from breaking package init, where the error could not be
// reported to the user.
func freeTSA() (*x509.Certificate, *x509.Certificate, error) {
	freeTSAOnce.Do(func() {
		root, err := parseCertPEM(freeTSARootPEM)
		if err != nil {
			freeTSAError = fmt.Errorf("embedded FreeTSA root CA is unusable: %w", err)
			return
		}
		leaf, err := parseCertPEM(freeTSATSAPEM)
		if err != nil {
			freeTSAError = fmt.Errorf("embedded FreeTSA TSA certificate is unusable: %w", err)
			return
		}
		freeTSARoot, freeTSALeaf = root, leaf
	})
	if freeTSAError != nil {
		return nil, nil, freeTSAError
	}
	return freeTSARoot, freeTSALeaf, nil
}

func parseCertPEM(body string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(body))
	if block == nil {
		return nil, errors.New("no PEM certificate block")
	}
	return x509.ParseCertificate(block.Bytes)
}

// FreeTSA's certificates, verbatim base64 PEM, so verification works with
// networking off. Sources, fetched 2026-12-05:
//
//	root CA  https://freetsa.org/files/cacert.pem
//	TSA cert https://freetsa.org/files/tsa.crt
//
// SHA-256 fingerprints, so anyone can confirm these bytes against the site:
//
//	root A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC
//	TSA  32:E8:41:A9:5C:C1:16:41:01:FF:DE:41:29:8E:F2:FC:75:C1:C4:37:2E:F0:95:E8:8A:6B:BD:47:DF:B1:91:FC
//
// The root is the trust anchor. The TSA cert is the leaf FreeTSA signs with
// today; it is not pinned, because a replacement leaf that still chains to the
// root must keep verifying, but it is kept so a token that arrives without a
// certificate can be diagnosed by name.
const freeTSARootPEM = `-----BEGIN CERTIFICATE-----
MIIH/zCCBeegAwIBAgIJAMHphhYNqOmAMA0GCSqGSIb3DQEBDQUAMIGVMREwDwYD
VQQKEwhGcmVlIFRTQTEQMA4GA1UECxMHUm9vdCBDQTEYMBYGA1UEAxMPd3d3LmZy
ZWV0c2Eub3JnMSIwIAYJKoZIhvcNAQkBFhNidXNpbGV6YXNAZ21haWwuY29tMRIw
EAYDVQQHEwlXdWVyemJ1cmcxDzANBgNVBAgTBkJheWVybjELMAkGA1UEBhMCREUw
HhcNMTYwMzEzMDE1MjEzWhcNNDEwMzA3MDE1MjEzWjCBlTERMA8GA1UEChMIRnJl
ZSBUU0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9y
ZzEiMCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJ
V3VlcnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFMIICIjANBgkq
hkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtgKODjAy8REQ2WTNqUudAnjhlCrpE6ql
mQfNppeTmVvZrH4zutn+NwTaHAGpjSGv4/WRpZ1wZ3BRZ5mPUBZyLgq0YrIfQ5Fx
0s/MRZPzc1r3lKWrMR9sAQx4mN4z11xFEO529L0dFJjPF9MD8Gpd2feWzGyptlel
b+PqT+++fOa2oY0+NaMM7l/xcNHPOaMz0/2olk0i22hbKeVhvokPCqhFhzsuhKsm
q4Of/o+t6dI7sx5h0nPMm4gGSRhfq+z6BTRgCrqQG2FOLoVFgt6iIm/BnNffUr7V
DYd3zZmIwFOj/H3DKHoGik/xK3E82YA2ZulVOFRW/zj4ApjPa5OFbpIkd0pmzxzd
EcL479hSA9dFiyVmSxPtY5ze1P+BE9bMU1PScpRzw8MHFXxyKqW13Qv7LWw4sbk3
SciB7GACbQiVGzgkvXG6y85HOuvWNvC5GLSiyP9GlPB0V68tbxz4JVTRdw/Xn/XT
FNzRBM3cq8lBOAVt/PAX5+uFcv1S9wFE8YjaBfWCP1jdBil+c4e+0tdywT2oJmYB
BF/kEt1wmGwMmHunNEuQNzh1FtJY54hbUfiWi38mASE7xMtMhfj/C4SvapiDN837
gYaPfs8x3KZxbX7C3YAsFnJinlwAUss1fdKar8Q/YVs7H/nU4c4Ixxxz4f67fcVq
M2ITKentbCMCAwEAAaOCAk4wggJKMAwGA1UdEwQFMAMBAf8wDgYDVR0PAQH/BAQD
AgHGMB0GA1UdDgQWBBT6VQ2MNGZRQ0z357OnbJWveuaklzCBygYDVR0jBIHCMIG/
gBT6VQ2MNGZRQ0z357OnbJWveuakl6GBm6SBmDCBlTERMA8GA1UEChMIRnJlZSBU
U0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9yZzEi
MCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJV3Vl
cnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFggkAwemGFg2o6YAw
MwYDVR0fBCwwKjAooCagJIYiaHR0cDovL3d3dy5mcmVldHNhLm9yZy9yb290X2Nh
LmNybDCBzwYDVR0gBIHHMIHEMIHBBgorBgEEAYHyJAEBMIGyMDMGCCsGAQUFBwIB
FidodHRwOi8vd3d3LmZyZWV0c2Eub3JnL2ZyZWV0c2FfY3BzLmh0bWwwMgYIKwYB
BQUHAgEWJmh0dHA6Ly93d3cuZnJlZXRzYS5vcmcvZnJlZXRzYV9jcHMucGRmMEcG
CCsGAQUFBwICMDsaOUZyZWVUU0EgdHJ1c3RlZCB0aW1lc3RhbXBpbmcgU29mdHdh
cmUgYXMgYSBTZXJ2aWNlIChTYWFTKTA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUH
MAGGG2h0dHA6Ly93d3cuZnJlZXRzYS5vcmc6MjU2MDANBgkqhkiG9w0BAQ0FAAOC
AgEAaK9+v5OFYu9M6ztYC+L69sw1omdyli89lZAfpWMMh9CRmJhM6KBqM/ipwoLt
nxyxGsbCPhcQjuTvzm+ylN6VwTMmIlVyVSLKYZcdSjt/eCUN+41K7sD7GVmxZBAF
ILnBDmTGJmLkrU0KuuIpj8lI/E6Z6NnmuP2+RAQSHsfBQi6sssnXMo4HOW5gtPO7
gDrUpVXID++1P4XndkoKn7Svw5n0zS9fv1hxBcYIHPPQUze2u30bAQt0n0iIyRLz
aWuhtpAtd7ffwEbASgzB7E+NGF4tpV37e8KiA2xiGSRqT5ndu28fgpOY87gD3ArZ
DctZvvTCfHdAS5kEO3gnGGeZEVLDmfEsv8TGJa3AljVa5E40IQDsUXpQLi8G+UC4
1DWZu8EVT4rnYaCw1VX7ShOR1PNCCvjb8S8tfdudd9zhU3gEB0rxdeTy1tVbNLXW
99y90xcwr1ZIDUwM/xQ/noO8FRhm0LoPC73Ef+J4ZBdrvWwauF3zJe33d4ibxEcb
8/pz5WzFkeixYM2nsHhqHsBKw7JPouKNXRnl5IAE1eFmqDyC7G/VT7OF669xM6hb
Ut5G21JE4cNK6NNucS+fzg1JPX0+3VhsYZjj7D5uljRvQXrJ8iHgr/M6j2oLHvTA
I2MLdq2qjZFDOCXsxBxJpbmLGBx9ow6ZerlUxzws2AWv2pk=
-----END CERTIFICATE-----`

const freeTSATSAPEM = `-----BEGIN CERTIFICATE-----
MIIGYDCCBEigAwIBAgIJAMLphhYNqOnNMA0GCSqGSIb3DQEBDQUAMIGVMREwDwYD
VQQKEwhGcmVlIFRTQTEQMA4GA1UECxMHUm9vdCBDQTEYMBYGA1UEAxMPd3d3LmZy
ZWV0c2Eub3JnMSIwIAYJKoZIhvcNAQkBFhNidXNpbGV6YXNAZ21haWwuY29tMRIw
EAYDVQQHEwlXdWVyemJ1cmcxDzANBgNVBAgTBkJheWVybjELMAkGA1UEBhMCREUw
HhcNMjYwMjE1MTk0NDIyWhcNNDAwMjAyMTk0NDIyWjCCAQsxETAPBgNVBAoMCEZy
ZWUgVFNBMQwwCgYDVQQLDANUU0ExdjB0BgNVBA0MbVRoaXMgY2VydGlmaWNhdGUg
ZGlnaXRhbGx5IHNpZ25zIGRvY3VtZW50cyBhbmQgdGltZSBzdGFtcCByZXF1ZXN0
cyBtYWRlIHVzaW5nIHRoZSBmcmVldHNhLm9yZyBvbmxpbmUgc2VydmljZXMxGDAW
BgNVBAMMD3d3dy5mcmVldHNhLm9yZzEkMCIGCSqGSIb3DQEJARYVYnVzaWxlemFz
QG1haWxib3gub3JnMRIwEAYDVQQHDAlXdWVyemJ1cmcxCzAJBgNVBAYTAkRFMQ8w
DQYDVQQIDAZCYXllcm4wdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASiFeGhstbLhxix
0o4UAumNSwHUUlOe3DBvs8fYs580wADW59oqGSCx15bp61TSmXkwLm1JW48XnbLL
izP6ZtjcvshV3H9uz2bS53sgDXhg1wLbIhAtraC+fHCytHeuVaujggHmMIIB4jAJ
BgNVHRMEAjAAMB0GA1UdDgQWBBQVwL0m69RdgtFdkyYxL+9wsotGXjAfBgNVHSME
GDAWgBT6VQ2MNGZRQ0z357OnbJWveuaklzALBgNVHQ8EBAMCBsAwFgYDVR0lAQH/
BAwwCgYIKwYBBQUHAwgwbAYIKwYBBQUHAQEEYDBeMDMGCCsGAQUFBzAChidodHRw
Oi8vd3d3LmZyZWV0c2Eub3JnL2ZpbGVzL2NhY2VydC5wZW0wJwYIKwYBBQUHMAGG
G2h0dHA6Ly93d3cuZnJlZXRzYS5vcmc6MjU2MDA3BgNVHR8EMDAuMCygKqAohiZo
dHRwOi8vd3d3LmZyZWV0c2Eub3JnL2NybC9yb290X2NhLmNybDCByAYDVR0gBIHA
MIG9MIG6BgMrBQgwgbIwMwYIKwYBBQUHAgEWJ2h0dHA6Ly93d3cuZnJlZXRzYS5v
cmcvZnJlZXRzYV9jcHMuaHRtbDAyBggrBgEFBQcCARYmaHR0cDovL3d3dy5mcmVl
dHNhLm9yZy9mcmVldHNhX2Nwcy5wZGYwRwYIKwYBBQUHAgIwOxo5RnJlZVRTQSB0
cnVzdGVkIHRpbWVzdGFtcGluZyBTb2Z0d2FyZSBhcyBhIFNlcnZpY2UgKFNhYVMp
MA0GCSqGSIb3DQEBDQUAA4ICAQBrMVS/YfnfMr0ziZnesBUOrDNRrNNgt3IgMNDw
Nhwl6oKWHVIhlYnM/5boljfbpZTAbqvxHI3ztT0/swxQOqTat5qBJRAY/VH1n/T4
M9uDjSuu3qfh0ZH5PL9ENqoVW44i5NT/znQev2MGXOAHwz9kZwwzz9MFX6hbGhBq
Wa+nlAqb7Y72KFzj33m1OVHxV2Wl4YD9f91bZTFpUEGW4Ktbkmxpf/iGIPaf4WHp
oBW/O6EzofMKYlz4yXyEBh0wRRVyXltLrj+MFHqhe+PsMBllq/dCaO4W/F+AuHEl
u7aUYWMASelphWAJiUsNMr5HAoeCSSgilqf1CSoWC+k6e4334Fym+Iy4csMex+PG
4rSdqXJVQ+AWEdRajSPKh7yDfpNkdnO6yqQJ/tSd11XQ5cL0M9jWuCD1zHlgA+u+
R2cry3yo23jD7qTGLhZqUvXCyWigH30/Q/RXjjDwrc4DJiQ+gRY0FhdTYqlvgMBP
r4LcJKnNksivdj+kbz7bVSbrBAzRiazK9l841/5XMtP9BvD0hKCpQFvP9PSgCC8E
QnKqgSe26FSJBaAQcA5TnK8NF4jkbElBxf/zyh7P3IjHso35jtgUWD1/itg9BJWb
YUwJ4tfILpB2F0wbk1GcZDCDZoyW3Xf3trApz/Zd93gF3joc9Hh9RFveKRzWQ7dd
Ut3egQ==
-----END CERTIFICATE-----`
