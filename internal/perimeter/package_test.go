package perimeter

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// clearConfigEnv removes the env overrides LoadConfig honours, so a package
// written by a test round-trips through the file alone.
func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"PERIMETER_LISTEN", "PERIMETER_UPSTREAM", "PERIMETER_ADMIN", "PERIMETER_MAZE",
		"PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER", "PERIMETER_ADMIN_TOKEN",
		"PERIMETER_PUBLIC_URL", "PERIMETER_WEBHOOK_URL", "PERIMETER_APP",
		"PERIMETER_RETENTION_DAYS", "PERIMETER_REPUTATION_HOURS",
	} {
		t.Setenv(name, "")
	}
}

func TestWritePackage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkg")
	res, err := WritePackage(dir, DefaultConfig(), PackageOptions{AdminHost: "quotes.example.com"})
	if err != nil {
		t.Fatalf("WritePackage: %v", err)
	}
	wantFiles := []string{"perimeter.yaml", "admin.crt", "admin.key", "Dockerfile", "docker-compose.yml", "README.txt"}
	if strings.Join(res.Files, ",") != strings.Join(wantFiles, ",") {
		t.Fatalf("files = %v, want %v", res.Files, wantFiles)
	}
	for _, name := range wantFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(res.Token) != 64 {
		t.Fatalf("token %q, want 32 bytes hex", res.Token)
	}
	key, err := os.Stat(filepath.Join(dir, "admin.key"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := key.Mode().Perm(); mode != 0o600 {
		t.Fatalf("admin.key mode %o, want 600", mode)
	}
	// The config holds the admin token: only the account that wrote it may read it.
	ymlInfo, err := os.Stat(filepath.Join(dir, "perimeter.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := ymlInfo.Mode().Perm(); mode != 0o600 {
		t.Fatalf("perimeter.yaml mode %o, want 600", mode)
	}

	yml, err := os.ReadFile(filepath.Join(dir, "perimeter.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"admin: 0.0.0.0:7701",
		"admin_token: " + res.Token,
		"cert: /etc/sentinel/admin.crt",
		"key: /etc/sentinel/admin.key",
		"data_dir: /data",
		"shield:",
		"budget:",
		"# Sentinel Perimeter configuration.",
	} {
		if !strings.Contains(string(yml), want) {
			t.Fatalf("perimeter.yaml missing %q:\n%s", want, yml)
		}
	}

	compose, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"8000:8000"`,
		`"7701:7701"`,
		"restart: unless-stopped",
		"./admin.crt:/etc/sentinel/admin.crt:ro",
		"./admin.key:/etc/sentinel/admin.key:ro",
		"./data:/data",
		"host.docker.internal:host-gateway",
	} {
		if !strings.Contains(string(compose), want) {
			t.Fatalf("docker-compose.yml missing %q:\n%s", want, compose)
		}
	}
	if strings.Contains(string(compose), "maze.bundle.json") {
		t.Fatalf("compose mounts a bundle that was not packaged:\n%s", compose)
	}

	readme, err := os.ReadFile(filepath.Join(dir, "README.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"docker compose up -d", "7701", res.CertSHA256, "Live → Perimeter"} {
		if !strings.Contains(string(readme), want) {
			t.Fatalf("README.txt missing %q:\n%s", want, readme)
		}
	}

	dockerfile, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"golang:1.27 AS build", "distroless/static", "ENTRYPOINT [\"/sentinel-perimeter\""} {
		if !strings.Contains(string(dockerfile), want) {
			t.Fatalf("Dockerfile missing %q:\n%s", want, dockerfile)
		}
	}
}

func TestWritePackageRefusesWhenAnyFileExists(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "admin.key"), []byte("taken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WritePackage(dir, DefaultConfig(), PackageOptions{}); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("WritePackage over an existing file: %v, want fs.ErrExist", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "admin.key" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("wrote %v despite refusing, want nothing new", names)
	}
}

func TestWritePackageBundleRoundTrip(t *testing.T) {
	clearConfigEnv(t)
	// A real signed bundle, exactly as Vantage's approve route writes it, with
	// the public key beside it. LoadBundle rejects anything else, so the test
	// proves the package's pair is the pair the container will load.
	bundlePath := writeSignedBundle(t, t.TempDir(), "maze", "Tradequote", time.Now())
	dir := filepath.Join(t.TempDir(), "pkg")
	res, err := WritePackage(dir, DefaultConfig(), PackageOptions{AdminHost: "10.0.0.5", BundlePath: bundlePath})
	if err != nil {
		t.Fatalf("WritePackage: %v", err)
	}
	if len(res.Files) != 8 || res.Files[6] != "maze.bundle.json" || res.Files[7] != "maze.bundle.pub.pem" {
		t.Fatalf("files = %v, want the bundle and its public key last", res.Files)
	}
	loaded, err := LoadBundle(filepath.Join(dir, "maze.bundle.json"))
	if err != nil {
		t.Fatalf("LoadBundle(packaged pair): %v", err)
	}
	if loaded.App != "Tradequote" || loaded.Signature == "" || len(loaded.Decoys) != 1 {
		t.Fatalf("packaged bundle = app %q signature %q decoys %d", loaded.App, loaded.Signature, len(loaded.Decoys))
	}
	compose, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"./maze.bundle.json:/etc/sentinel/maze.bundle.json:ro",
		"./maze.bundle.pub.pem:/etc/sentinel/maze.bundle.pub.pem:ro",
	} {
		if !strings.Contains(string(compose), want) {
			t.Fatalf("compose does not mount %q:\n%s", want, compose)
		}
	}

	cfg, err := LoadConfig(filepath.Join(dir, "perimeter.yaml"))
	if err != nil {
		t.Fatalf("LoadConfig(package): %v", err)
	}
	if cfg.AdminToken != res.Token {
		t.Fatalf("token round-trip = %q, want %q", cfg.AdminToken, res.Token)
	}
	if cfg.Admin != "0.0.0.0:7701" {
		t.Fatalf("admin = %q", cfg.Admin)
	}
	if cfg.AdminTLS.Cert != "/etc/sentinel/admin.crt" || cfg.AdminTLS.Key != "/etc/sentinel/admin.key" {
		t.Fatalf("admin_tls = %+v", cfg.AdminTLS)
	}
	if cfg.DataDir != "/data" {
		t.Fatalf("data_dir = %q", cfg.DataDir)
	}
	if cfg.MazeBundle != "/etc/sentinel/maze.bundle.json" {
		t.Fatalf("maze_bundle = %q", cfg.MazeBundle)
	}
	if cfg.Tripwire.Ledger != "/data/tripwire-ledger.jsonl" {
		t.Fatalf("ledger = %q, want the data_dir default", cfg.Tripwire.Ledger)
	}
	if cfg.Alerts.MinIntervalMinutes != 60 {
		t.Fatalf("min_interval_minutes = %d, want 60", cfg.Alerts.MinIntervalMinutes)
	}
}

func TestPackageCertMatchesFingerprintAndHost(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkg")
	res, err := WritePackage(dir, DefaultConfig(), PackageOptions{AdminHost: "10.0.0.5"})
	if err != nil {
		t.Fatalf("WritePackage: %v", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "admin.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("admin.crt is not a PEM certificate:\n%s", certPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse admin.crt: %v", err)
	}
	sum := sha256.Sum256(cert.Raw)
	if got := hex.EncodeToString(sum[:]); got != res.CertSHA256 {
		t.Fatalf("CertSHA256 = %q, want %q", res.CertSHA256, got)
	}
	if cert.PublicKeyAlgorithm.String() != "ECDSA" {
		t.Fatalf("public key %v, want ECDSA", cert.PublicKeyAlgorithm)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve.Params().Name != "P-256" {
		t.Fatalf("certificate key is not ECDSA P-256: %T", cert.PublicKey)
	}
	if cert.NotAfter.Sub(cert.NotBefore) < 700*24*time.Hour {
		t.Fatalf("certificate valid %v, want about two years", cert.NotAfter.Sub(cert.NotBefore))
	}
	var hasHostIP, hasLoopback, hasLocalhost bool
	for _, ip := range cert.IPAddresses {
		switch ip.String() {
		case "10.0.0.5":
			hasHostIP = true
		case "127.0.0.1":
			hasLoopback = true
		}
	}
	for _, name := range cert.DNSNames {
		if name == "localhost" {
			hasLocalhost = true
		}
	}
	if !hasHostIP || !hasLoopback || !hasLocalhost {
		t.Fatalf("SANs = ips %v dns %v, want 10.0.0.5, 127.0.0.1 and localhost", cert.IPAddresses, cert.DNSNames)
	}

	keyPEM, err := os.ReadFile(filepath.Join(dir, "admin.key"))
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "EC PRIVATE KEY" {
		t.Fatalf("admin.key is not an EC private key:\n%s", keyPEM)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse admin.key: %v", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("admin.key does not belong to admin.crt")
	}
}

func TestPackageCertHostName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkg")
	res, err := WritePackage(dir, DefaultConfig(), PackageOptions{AdminHost: "quotes.example.com:7701"})
	if err != nil {
		t.Fatalf("WritePackage: %v", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "admin.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("quotes.example.com"); err != nil {
		t.Fatalf("certificate does not cover the admin host: %v", err)
	}
	if res.CertSHA256 == "" {
		t.Fatal("no certificate fingerprint")
	}
}

func TestLoadConfigDataDir(t *testing.T) {
	clearConfigEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PERIMETER_APP", "Tradequote")
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	body := "data_dir: \"~/perimeter-data\"\nadmin_tls:\n  cert: \"~/tls/admin.crt\"\n  key: \"~/tls/admin.key\"\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.DataDir != filepath.Join(home, "perimeter-data") {
		t.Fatalf("data_dir = %q, want the expanded path", cfg.DataDir)
	}
	if cfg.AdminTLS.Cert != filepath.Join(home, "tls/admin.crt") || cfg.AdminTLS.Key != filepath.Join(home, "tls/admin.key") {
		t.Fatalf("admin_tls = %+v, want expanded paths", cfg.AdminTLS)
	}
	if want := filepath.Join(home, "perimeter-data", "tripwire-ledger.jsonl"); cfg.Tripwire.Ledger != want {
		t.Fatalf("ledger = %q, want %q", cfg.Tripwire.Ledger, want)
	}
	if cfg.App != "Tradequote" {
		t.Fatalf("app = %q, want $PERIMETER_APP", cfg.App)
	}
	if cfg.PublicURL != "" {
		t.Fatalf("public_url = %q, want no invented default", cfg.PublicURL)
	}
	if cfg.Alerts.MinIntervalMinutes != 60 {
		t.Fatalf("min_interval_minutes = %d, want 60", cfg.Alerts.MinIntervalMinutes)
	}
}

func TestLoadConfigEnvOverrides(t *testing.T) {
	clearConfigEnv(t)
	token := "test" + "-admin" + "-token"
	t.Setenv("PERIMETER_ADMIN_TOKEN", token)
	t.Setenv("PERIMETER_PUBLIC_URL", "https://quotes.example.com")
	t.Setenv("PERIMETER_WEBHOOK_URL", "https://hooks.example.com/perimeter")
	ledger := filepath.Join(t.TempDir(), "ledger.jsonl")
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", ledger)
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	body := "listen: \":9000\"\ndata_dir: \"/var/lib/perimeter\"\nalerts:\n  webhook_url: \"\"\n  min_interval_minutes: 0\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.AdminToken != token {
		t.Fatalf("admin_token = %q, want the env override", cfg.AdminToken)
	}
	if cfg.PublicURL != "https://quotes.example.com" {
		t.Fatalf("public_url = %q, want the env override", cfg.PublicURL)
	}
	if cfg.Alerts.WebhookURL != "https://hooks.example.com/perimeter" {
		t.Fatalf("webhook_url = %q, want the env override", cfg.Alerts.WebhookURL)
	}
	if cfg.Tripwire.Ledger != ledger {
		t.Fatalf("ledger = %q, want the env override", cfg.Tripwire.Ledger)
	}
	if cfg.Alerts.MinIntervalMinutes != 60 {
		t.Fatalf("min_interval_minutes = %d, want the 60 default", cfg.Alerts.MinIntervalMinutes)
	}
	if cfg.DataDir != "/var/lib/perimeter" {
		t.Fatalf("data_dir = %q", cfg.DataDir)
	}
}

// TestLoadConfigOverridesAfterMain: PUT /config on a packaged gateway writes
// perimeter.overrides.yaml into the data volume, and the next start replays it
// over the read-only main file.
func TestLoadConfigOverridesAfterMain(t *testing.T) {
	clearConfigEnv(t)
	dataDir := t.TempDir()
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	body := "listen: \":9000\"\ndata_dir: \"" + dataDir + "\"\nbudget:\n  records_per_session: 100\nroutes: []\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	overrides := "thresholds: [0.5, 0.8, 0.97]\nbudget:\n  records_per_session: 42\nroutes:\n  - prefix: /api/public/\n    mode: api\n"
	if err := os.WriteFile(filepath.Join(dataDir, "perimeter.overrides.yaml"), []byte(overrides), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Listen != ":9000" {
		t.Fatalf("listen = %q, want the main file's value", cfg.Listen)
	}
	if cfg.Budget.RecordsPerSession != 42 || len(cfg.Routes) != 1 || cfg.Routes[0].Mode != RouteAPI {
		t.Fatalf("overrides not replayed: budget %+v routes %+v", cfg.Budget, cfg.Routes)
	}
	if cfg.Thresholds[0] != 0.5 {
		t.Fatalf("thresholds = %v, want the overrides", cfg.Thresholds)
	}
}
