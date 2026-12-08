package witness

import (
	"crypto/x509"
	"encoding/pem"
	"os/exec"
	"runtime"
)

// darwinRoots loads the trust anchors macOS keeps in its SystemRootCertificates
// keychain and returns them as an explicit pool.
//
// Why not x509.SystemCertPool: on macOS that pool delegates chain building to
// the operating system, and Ventura+ refuses certificates it considers
// non-Apple-conformant. DigiCert's timestamp responder is one of them, so every
// token from that authority failed with "certificate is not standards
// compliant" even though the token was perfectly good. A pool we build and pass
// ourselves makes Go do the chain building, where the same certificate verifies
// cleanly (golang/go#63995).
func darwinRoots() (*x509.CertPool, int, error) {
	out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p",
		"/System/Library/Keychains/SystemRootCertificates.keychain").Output()
	if err != nil {
		return nil, 0, err
	}
	pool := x509.NewCertPool()
	n := 0
	for len(out) > 0 {
		var blk *pem.Block
		blk, out = pem.Decode(out)
		if blk == nil {
			break
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			pool.AddCert(c)
			n++
		}
	}
	return pool, n, nil
}

// systemRoots is the trust anchor set the verifier uses for a public timestamp
// authority. On macOS it is read from the keychain so Go, not the OS, builds the
// chain; everywhere else the platform pool is already a plain Go pool.
//
// An empty or unreadable set is reported as a problem by the caller rather than
// silently trusting nothing: "no roots" must read as "cannot verify", never as
// "verified".
func systemRoots() (*x509.CertPool, string) {
	if runtime.GOOS == "darwin" {
		if pool, n, err := darwinRoots(); err == nil && n > 0 {
			return pool, ""
		} else if err != nil {
			// Fall through to the platform pool, which may still work, and note it.
			if p, perr := x509.SystemCertPool(); perr == nil {
				return p, "macOS system roots unavailable (" + err.Error() + "); using the platform verifier, which may reject a valid TSA certificate"
			}
			return nil, "no certificate roots available: " + err.Error()
		}
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		return nil, "no system certificate store to check a timestamp against"
	}
	return pool, ""
}
