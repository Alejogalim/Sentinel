package perimeter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// packageDockerfile builds the gateway from source and copies it into a minimal static image.
const packageDockerfile = `FROM golang:1.27 AS build
RUN CGO_ENABLED=0 go install github.com/Alejogalim/sentinel/cmd/sentinel-perimeter@latest

FROM gcr.io/distroless/static
COPY --from=build /go/bin/sentinel-perimeter /sentinel-perimeter
ENTRYPOINT ["/sentinel-perimeter", "-config", "/etc/sentinel/perimeter.yaml"]
`

// packageCompose runs the gateway with the app's port public and the admin port
// reachable from the network: the desktop dials it over TLS, so it cannot stay
// on the container's loopback. The driver's firewall rule keeps it private.
func packageCompose(bundle bool) []byte {
	var b strings.Builder
	b.WriteString(`services:
  perimeter:
    build: .
    ports:
      - "8000:8000"
      - "7701:7701"
    extra_hosts: ["host.docker.internal:host-gateway"]
    restart: unless-stopped
    volumes:
      - ./perimeter.yaml:/etc/sentinel/perimeter.yaml:ro
      - ./admin.crt:/etc/sentinel/admin.crt:ro
      - ./admin.key:/etc/sentinel/admin.key:ro
`)
	if bundle {
		b.WriteString("      - ./maze.bundle.json:/etc/sentinel/maze.bundle.json:ro\n")
		b.WriteString("      - ./maze.bundle.pub.pem:/etc/sentinel/maze.bundle.pub.pem:ro\n")
	}
	b.WriteString("      - ./data:/data\n")
	return []byte(b.String())
}

// packageYAMLHeader documents the deployment facts the generated config cannot infer.
const packageYAMLHeader = `# Sentinel Perimeter configuration.
#
# Client IP: every per-address budget is keyed on the address that connects to Perimeter.
# Behind a CDN, load balancer, Docker Desktop or rootless Docker that is the proxy's own
# address, so every visitor would share one budget and one pin. Set trusted_proxies to the
# proxy's CIDR ranges: when the connecting peer is trusted, the client is the rightmost
# X-Forwarded-For hop that is not itself trusted. Left empty, X-Forwarded-For is ignored
# (it would only ever be what the client claims).
#
# Upstream reachability: the container must be able to reach upstream. Tradequote binds
# 127.0.0.1:8080 by default, which a container cannot reach through host.docker.internal;
# start it with -addr 0.0.0.0:8080 (or point upstream at an address the container can
# reach) before starting the gateway.
#
# Admin API: listens on 0.0.0.0:7701 inside the container and is served over the TLS pair
# generated beside this file (admin.crt/admin.key). Every admin route but /healthz needs
# the admin_token below. Keep admin.key and this file to yourself.
#
# vouch_pub is empty: the verified-client key stays on your desktop, and the package
# mounts no file for it, so that tier is off on this server.
#
# State: data_dir is the container's /data volume (./data on the host) and holds the
# SQLite store, the cookie secret and the watermark ledger.
`

// packageReadme is the three steps that take a package from the desktop to a server.
func packageReadme(fingerprint string) string {
	return `Sentinel Perimeter — set up on your server
===========================================

1. Point it at your app.
   Edit upstream and public_url in perimeter.yaml beside this file:
     upstream:   the address your app answers on from the container
                 (for an app on this host: "http://host.docker.internal:8080")
     public_url: the address your visitors use ("https://quotes.example.com")
   Everything else — the admin token, the admin TLS pair, the data volume — is
   already set up. Do not share this directory: admin.key and perimeter.yaml let
   anyone who has them in read the gateway's data.

2. Start it, then let only yourself in.
     docker compose up -d
   The admin API listens on TCP 7701. Allow that port only from your own IP
   (for example, ufw: sudo ufw allow from <your IP> to any port 7701 proto tcp,
   or the same rule in your cloud firewall) and from nowhere else.

3. Connect Sentinel.
   In Sentinel: Live → Perimeter → paste https://<your server>:7701 as the admin
   address and the public URL above. Sentinel pins this certificate:
     SHA-256 ` + fingerprint + `
`
}

// packageFile is one file of a package.
type packageFile struct {
	name string
	data []byte
	mode fs.FileMode
}

// PackageOptions is what the desktop knows when it packages a gateway for a server.
type PackageOptions struct {
	AdminHost  string // host name or IP the desktop will dial for the admin API; SAN of the admin cert
	BundlePath string // signed Maze bundle to ship; "" = none
}

// PackageResult is what the desktop keeps to reach the packaged gateway.
type PackageResult struct {
	Files      []string
	Token      string // admin bearer token
	CertSHA256 string // hex sha256 of the admin certificate DER, pinned by the desktop
}

// WritePackage writes a self-hosting package into dir (created if missing):
// perimeter.yaml, the admin TLS pair, Dockerfile, docker-compose.yml, README.txt
// and, when opts names one, the Maze bundle with the public key beside it.
// It writes nothing and returns an error wrapping fs.ErrExist when any of those
// files is already there, and removes what it wrote if a later file fails.
func WritePackage(dir string, cfg Config, opts PackageOptions) (PackageResult, error) {
	var bundle, bundlePub []byte
	if opts.BundlePath != "" {
		b, err := os.ReadFile(opts.BundlePath)
		if err != nil {
			return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
		}
		bundle = b
		// LoadBundle proves the bundle against the key Vantage writes beside it;
		// a package without it crash-loops the container on start.
		pubPath := strings.TrimSuffix(opts.BundlePath, ".json") + ".pub.pem"
		pub, err := os.ReadFile(pubPath)
		if err != nil {
			return PackageResult{}, fmt.Errorf("perimeter: package: bundle public key: %w", err)
		}
		bundlePub = pub
	}
	token, err := newAdminToken()
	if err != nil {
		return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
	}
	cert, err := newAdminCert(opts.AdminHost)
	if err != nil {
		return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
	}

	cfg.Admin = "0.0.0.0:7701" // container-internal; compose publishes it
	cfg.AdminToken = token
	cfg.AdminTLS = AdminTLS{Cert: "/etc/sentinel/admin.crt", Key: "/etc/sentinel/admin.key"}
	cfg.DataDir = "/data"
	// Paths on the packaging machine mean nothing inside the container: the data
	// volume holds the ledger, and the vouch key stays on the desktop (the
	// package mounts no file for it), so the verified-client gate is off there.
	cfg.Tripwire.Ledger = "/data/tripwire-ledger.jsonl"
	cfg.VouchPub = ""
	cfg.MazeBundle = ""
	// The public address is not known at packaging time: the README asks for it.
	cfg.PublicURL = ""
	if bundle != nil {
		cfg.MazeBundle = "/etc/sentinel/maze.bundle.json"
	}
	yml, err := yaml.Marshal(cfg)
	if err != nil {
		return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
	}
	yml = append([]byte(packageYAMLHeader), yml...)

	files := []packageFile{
		{"perimeter.yaml", yml, 0o600},
		{"admin.crt", cert.certPEM, 0o644},
		{"admin.key", cert.keyPEM, 0o600},
		{"Dockerfile", []byte(packageDockerfile), 0o644},
		{"docker-compose.yml", packageCompose(bundle != nil), 0o644},
		{"README.txt", []byte(packageReadme(cert.sum)), 0o644},
	}
	if bundle != nil {
		files = append(files,
			packageFile{"maze.bundle.json", bundle, 0o644},
			packageFile{"maze.bundle.pub.pem", bundlePub, 0o644},
		)
	}
	return writePackageFiles(dir, files, token, cert.sum)
}

// writePackageFiles writes files into dir, all or nothing.
func writePackageFiles(dir string, files []packageFile, token, sum string) (PackageResult, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
	}
	// Check every target first: if any is taken, write nothing at all.
	for _, f := range files {
		if _, err := os.Lstat(filepath.Join(dir, f.name)); err == nil {
			return PackageResult{}, fmt.Errorf("perimeter: package: %s: %w", f.name, fs.ErrExist)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
		}
	}

	var created []string
	cleanup := func() {
		for _, name := range created {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	names := make([]string, 0, len(files))
	for _, f := range files {
		path := filepath.Join(dir, f.name)
		fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err != nil {
			cleanup()
			return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
		}
		created = append(created, f.name)
		if _, err := fh.Write(f.data); err != nil {
			_ = fh.Close()
			cleanup()
			return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
		}
		if err := fh.Close(); err != nil {
			cleanup()
			return PackageResult{}, fmt.Errorf("perimeter: package: %w", err)
		}
		names = append(names, f.name)
	}
	return PackageResult{Files: names, Token: token, CertSHA256: sum}, nil
}

// adminCert is a generated self-signed certificate pair.
type adminCert struct {
	certPEM []byte
	keyPEM  []byte
	sum     string // hex sha256 of the leaf DER
}

// newAdminCert mints the admin listener's ECDSA P-256 certificate: valid two
// years, for AdminHost (IP or DNS name) when set and always for localhost and
// 127.0.0.1, so the gateway answers on either address the desktop dials.
func newAdminCert(adminHost string) (adminCert, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return adminCert{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return adminCert{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sentinel-perimeter admin", Organization: []string{"Sentinel"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	// The desktop may hand over "host:port" or a bare host; the SAN wants the host.
	host := adminHost
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host != "" {
		if ip := net.ParseIP(host); ip != nil {
			dup := false
			for _, have := range tmpl.IPAddresses {
				if have.Equal(ip) {
					dup = true
				}
			}
			if !dup {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		} else if host != "localhost" {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return adminCert{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return adminCert{}, err
	}
	sum := sha256.Sum256(der)
	return adminCert{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		sum:     hex.EncodeToString(sum[:]),
	}, nil
}

// newAdminToken is the bearer token the desktop sends: 32 random bytes, hex.
func newAdminToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
