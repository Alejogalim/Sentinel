package perimeter

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is Perimeter's configuration (perimeter.yaml).
type Config struct {
	Listen     string       `yaml:"listen" json:"listen"`         // default ":8000"
	Upstream   string       `yaml:"upstream" json:"upstream"`     // default "http://localhost:8080"
	Admin      string       `yaml:"admin" json:"admin"`           // default "127.0.0.1:7701"
	Thresholds Thresholds   `yaml:"thresholds" json:"thresholds"` // default DefaultThresholds
	Ladder     Ladder       `yaml:"ladder" json:"ladder"`
	Shield     ShieldConfig `yaml:"shield" json:"shield"`           // attack signatures and abuse limits
	Budget     Budget       `yaml:"budget" json:"budget"`           // anti-copy budgets
	MazeBundle string       `yaml:"maze_bundle" json:"maze_bundle"` // path to maze.bundle.json; "" = newest verifying bundle in the Maze dir, else honest notices
	VouchPub   string       `yaml:"vouch_pub" json:"vouch_pub"`     // Ed25519 key for the verified-client tier; "" = gate off
	// VouchExportsPerToken is how many times one verified token session may export per
	// 15 minutes before the export answers 429. Zero or less means 2.
	VouchExportsPerToken int      `yaml:"vouch_exports_per_token" json:"vouch_exports_per_token"`
	Tripwire             Tripwire `yaml:"tripwire" json:"tripwire"` // canary/watermark ledger
	// TrustedProxies lists the CIDR ranges of proxies whose X-Forwarded-For may be trusted.
	// When the direct peer is in one of them, the client address (the key every per-IP
	// budget uses) is the rightmost X-Forwarded-For hop that is not itself trusted. Empty
	// means the peer address is the client and X-Forwarded-For is ignored.
	TrustedProxies []string `yaml:"trusted_proxies" json:"trusted_proxies"`
	// TLS turns the gateway into an HTTPS reverse proxy, which is how it fronts
	// a real site rather than a local demo. Empty TLSListen keeps plain HTTP
	// (behind an existing terminator, or on loopback), which stays the default.
	TLSListen string `yaml:"tls_listen" json:"tls_listen"`
	TLSCert   string `yaml:"tls_cert" json:"tls_cert"`
	TLSKey    string `yaml:"tls_key" json:"tls_key"`
	// Sites lets one instance front several hostnames, each with its own
	// upstream: one box protecting a company's three sites instead of three
	// boxes. The default Upstream serves every host not listed here, and a
	// wildcard entry ("*.example.com") covers a whole family.
	Sites []Site `yaml:"sites" json:"sites"`
	// Retention is how long a raw client address is kept. Recognition does not
	// need it: the keyed hash in the session row outlives the address.
	Retention Retention `yaml:"retention" json:"retention"`
	// Reputation is how long a judged client is remembered, and how much silence
	// forgives. Zero max age turns memory off and restores the old behaviour.
	Reputation ReputationConfig `yaml:"reputation" json:"reputation"`

	// App is the display name of the app this gateway fronts; default $PERIMETER_APP.
	App string `yaml:"app" json:"app"`
	// PublicURL is how visitors reach the gateway. It has no default: a gateway
	// behind a tunnel or on a server does not know the address a visitor uses,
	// and a made-up localhost would send the selftest to the wrong machine.
	// `/status` reports it empty until the operator sets it.
	PublicURL string `yaml:"public_url" json:"public_url"`
	// AdminToken, when set, is required as "Authorization: Bearer <token>" on every
	// admin route but /healthz, and non-loopback hosts are accepted. Empty keeps the
	// admin API loopback-only and unauthenticated. Never returned by GET /config.
	AdminToken string   `yaml:"admin_token" json:"-"`
	AdminTLS   AdminTLS `yaml:"admin_tls" json:"admin_tls"`
	// Routes sets a policy per path prefix (longest prefix wins); unmatched = browser.
	Routes []Route `yaml:"routes" json:"routes"`
	Alerts Alerts  `yaml:"alerts" json:"alerts"`
	// DataDir, when set, holds the store (sentinel.db), the cookie secret (secret) and
	// the watermark ledger (tripwire-ledger.jsonl). Explicit env vars still win.
	DataDir string `yaml:"data_dir" json:"data_dir"`
}

// AdminTLS is the certificate pair the admin listener serves when both are set.
type AdminTLS struct {
	Cert string `yaml:"cert" json:"cert"`
	Key  string `yaml:"key" json:"key"`
}

// Route modes.
const (
	RouteBrowser = "browser" // full model: headless/no-JS/beacon scoring, budgets, shield
	RouteAPI     = "api"     // budgets, shield and record counting only
)

// Route is the policy for one path prefix.
type Route struct {
	Prefix string `yaml:"prefix" json:"prefix"`
	Mode   string `yaml:"mode" json:"mode"` // RouteBrowser | RouteAPI
}

// Alerts configures the gateway's own webhook (it fires while the desktop is closed).
type Alerts struct {
	// WebhookURL is a credential-bearing endpoint, so JSON responses never carry
	// it (GET /config and the PUT answer show WebhookSet instead).
	WebhookURL         string `yaml:"webhook_url" json:"-"`
	WebhookSet         bool   `yaml:"-" json:"webhookSet"`
	MinIntervalMinutes int    `yaml:"min_interval_minutes" json:"min_interval_minutes"` // default 60
}

// Site is one hostname this instance protects.
type Site struct {
	Host     string `yaml:"host" json:"host"`         // "example.com", "example.com:443" or "*.example.com"
	Upstream string `yaml:"upstream" json:"upstream"` // absolute URL
}

// Retention bounds how long the raw client address lives in the store. The
// watermark ledger never holds one — it records the keyed hash — so a sweep
// never has to rewrite a chained line.
type Retention struct {
	Days int `yaml:"days" json:"days"` // default 30; 0 keeps addresses forever
}

// ReputationConfig is the memory of clients already judged.
type ReputationConfig struct {
	MaxAgeHours int `yaml:"max_age_hours" json:"max_age_hours"` // default 168 (7 days)
	DecayHours  int `yaml:"decay_hours" json:"decay_hours"`     // default 24: one level forgiven per quiet day
}

// Budget bounds how much a client may fetch without being treated as a copier.
type Budget struct {
	// CookielessPer10m is the cookie-less page/API request count from one IP in ten
	// minutes above which every new cookie-less session starts at level 2 (level 3 at
	// twice that), so dropping the cookie buys a copier nothing.
	CookielessPer10m int `yaml:"cookieless_per_10m" json:"cookieless_per_10m"`
	// CookielessDataPer10m is the cookie-less data response count from one IP in ten
	// minutes above which each further one is refused with a 429 and no upstream call. A
	// response counts as data when it is not HTML, whatever the request claimed: a browser
	// that received the cookie on its HTML sends it on every same-origin fetch, so a
	// cookie-less fetch of data is a copier that dropped it.
	CookielessDataPer10m int `yaml:"cookieless_data_per_10m" json:"cookieless_data_per_10m"`
	// RecordsPerSession is the number of distinct data records one session may receive
	// before it reaches level 2 (twice that: level 3). A record is one element of a JSON
	// response's record array, counted by its canonical hash whatever the method, page or
	// query that returned it, so repeated fetches of a page buy nothing.
	RecordsPerSession int `yaml:"records_per_session" json:"records_per_session"`
	// RecordsPerIPDay is the number of distinct data records one address may receive
	// across all its sessions in the rolling 24 hours before every session from that
	// address is pinned at level 3 for data responses (signal "ip_budget"). It bounds what
	// rotating session cookies buys a copier: the address still sees the catalog once.
	RecordsPerIPDay int `yaml:"records_per_ip_day" json:"records_per_ip_day"`
	// HeavyReaderRecords is the number of distinct data records a session must have received
	// before it counts as a heavy reader for the coverage budget. Zero or less means 50.
	HeavyReaderRecords int `yaml:"heavy_reader_records" json:"heavy_reader_records"`
	// CoveragePerHour is how many distinct records all heavy readers together may receive in
	// a rolling hour before a response that would hand a heavy reader a record not already
	// served in that hour is withheld (signal "coverage"). It bounds what rotating addresses
	// buys a copier: each address stays under its own budgets, the catalogue does not. Zero
	// (the default) turns it off; light readers and verified exports are never touched.
	CoveragePerHour int `yaml:"coverage_per_hour" json:"coverage_per_hour"`
}

// DefaultBudget is 30 cookie-less requests and 5 cookie-less data requests per IP per ten
// minutes, 300 distinct records per session (600 → level 3) and 800 per address per day:
// far above a human's browsing (a page carries at most 24 rows, and a search session stays
// in the dozens), far below a full catalog copy (2000 rows is 84 pages).
func DefaultBudget() Budget {
	return Budget{
		CookielessPer10m: 30, CookielessDataPer10m: 5,
		RecordsPerSession: 300, RecordsPerIPDay: 800,
		// On by default: a catalogue copy is bounded by how much of it any heavy
		// reader may take in an hour, across sessions and addresses, not by how
		// politely each session behaved. Off was the "protect a demo" default;
		// it is the default that let a distributed copier take everything.
		CoveragePerHour: 600,
	}
}

// Tripwire is the canary and watermark configuration. The ledger is the JSONL file Decode
// reads: each decoy-row mark and each record key order is written once per session, so a
// leaked copy can be tied back to the session that received it. "" disables both.
type Tripwire struct {
	Ledger string `yaml:"ledger" json:"ledger"`
}

// Ladder toggles each response step.
type Ladder struct {
	DecoyLinks bool `yaml:"decoy_links" json:"decoy_links"` // level ≥2
	Maze       bool `yaml:"maze" json:"maze"`               // level ≥2
	Tarpit     bool `yaml:"tarpit" json:"tarpit"`           // level 3
}

// DefaultConfig has every ladder step on.
func DefaultConfig() Config {
	return Config{
		Listen:     ":8000",
		Upstream:   "http://localhost:8080",
		Admin:      "127.0.0.1:7701",
		Thresholds: DefaultThresholds,
		Ladder:     Ladder{DecoyLinks: true, Maze: true, Tarpit: true},
		Shield:     DefaultShield(),
		Budget:     DefaultBudget(),
		VouchPub:   DefaultVouchPub(),
		Tripwire:   Tripwire{Ledger: DefaultTripwireLedger()},

		VouchExportsPerToken: 2,

		Retention:  Retention{Days: 30},
		Reputation: ReputationConfig{MaxAgeHours: 168, DecayHours: 24},

		Alerts: Alerts{MinIntervalMinutes: 60},
	}
}

// LoadConfig reads path (YAML) over DefaultConfig, then <data_dir>/perimeter.overrides.yaml
// over that when data_dir is set; path "" → defaults. Env overrides afterwards: PERIMETER_LISTEN, PERIMETER_UPSTREAM, PERIMETER_ADMIN, PERIMETER_MAZE, PERIMETER_VOUCH_PUB, PERIMETER_TRIPWIRE_LEDGER, PERIMETER_ADMIN_TOKEN, PERIMETER_PUBLIC_URL, PERIMETER_WEBHOOK_URL. App falls back to $PERIMETER_APP when the file does not name one.
// Last, a leading "~/" in maze_bundle, vouch_pub, tripwire.ledger, admin_tls.cert, admin_tls.key and data_dir expands to the home directory, and a data_dir without a ledger path puts the ledger in that directory.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("perimeter: config: %w", err)
		}
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			return cfg, fmt.Errorf("perimeter: config %s: %w", path, err)
		}
	}
	// A packaged gateway's main config sits on a read-only mount, so PUT /config
	// saves the mutable half (thresholds, ladder, budget, routes) beside the data
	// volume and it is replayed over the file here. A deployment without a
	// data_dir keeps saving to the -config file itself.
	if cfg.DataDir != "" {
		overrides := filepath.Join(expandHome(cfg.DataDir), "perimeter.overrides.yaml")
		b, err := os.ReadFile(overrides)
		switch {
		case err == nil:
			if err := yaml.Unmarshal(b, &cfg); err != nil {
				return cfg, fmt.Errorf("perimeter: config %s: %w", overrides, err)
			}
		case !os.IsNotExist(err):
			return cfg, fmt.Errorf("perimeter: config %s: %w", overrides, err)
		}
	}
	if v := os.Getenv("PERIMETER_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("PERIMETER_UPSTREAM"); v != "" {
		cfg.Upstream = v
	}
	if v := os.Getenv("PERIMETER_ADMIN"); v != "" {
		cfg.Admin = v
	}
	if v := os.Getenv("PERIMETER_MAZE"); v != "" {
		cfg.MazeBundle = v
	}
	if v := os.Getenv("PERIMETER_VOUCH_PUB"); v != "" {
		cfg.VouchPub = v
	}
	if v := os.Getenv("PERIMETER_TRIPWIRE_LEDGER"); v != "" {
		cfg.Tripwire.Ledger = v
	}
	if v := os.Getenv("PERIMETER_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Retention.Days = n
		}
	}
	if v := os.Getenv("PERIMETER_TLS_LISTEN"); v != "" {
		cfg.TLSListen = v
	}
	if v := os.Getenv("PERIMETER_TLS_CERT"); v != "" {
		cfg.TLSCert = v
	}
	if v := os.Getenv("PERIMETER_TLS_KEY"); v != "" {
		cfg.TLSKey = v
	}
	if v := os.Getenv("PERIMETER_REPUTATION_HOURS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Reputation.MaxAgeHours = n
		}
	}
	if v := os.Getenv("PERIMETER_ADMIN_TOKEN"); v != "" {
		cfg.AdminToken = v
	}
	if v := os.Getenv("PERIMETER_PUBLIC_URL"); v != "" {
		cfg.PublicURL = v
	}
	if v := os.Getenv("PERIMETER_WEBHOOK_URL"); v != "" {
		cfg.Alerts.WebhookURL = v
	}
	if cfg.App == "" {
		cfg.App = os.Getenv("PERIMETER_APP")
	}
	cfg.MazeBundle = expandHome(cfg.MazeBundle)
	cfg.VouchPub = expandHome(cfg.VouchPub)
	cfg.Tripwire.Ledger = expandHome(cfg.Tripwire.Ledger)
	cfg.AdminTLS.Cert = expandHome(cfg.AdminTLS.Cert)
	cfg.AdminTLS.Key = expandHome(cfg.AdminTLS.Key)
	cfg.DataDir = expandHome(cfg.DataDir)

	// A data_dir is the packaged deployment's one writable volume: the ledger
	// lives there unless the file or the environment names another path.
	if cfg.DataDir != "" && os.Getenv("PERIMETER_TRIPWIRE_LEDGER") == "" && cfg.Tripwire.Ledger == DefaultTripwireLedger() {
		cfg.Tripwire.Ledger = filepath.Join(cfg.DataDir, "tripwire-ledger.jsonl")
	}
	if cfg.Alerts.MinIntervalMinutes <= 0 {
		cfg.Alerts.MinIntervalMinutes = 60
	}
	return cfg, nil
}

// expandHome replaces a leading "~/" with the home directory. Any other value, "~" alone and
// "~user/..." included, is returned unchanged, as is every value when the home directory
// cannot be found.
func expandHome(p string) string {
	if !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, p[len("~/"):])
}
