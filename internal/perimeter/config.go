package perimeter

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config is Perimeter's configuration (perimeter.yaml).
type Config struct {
	Listen     string     `yaml:"listen" json:"listen"`         // default ":8000"
	Upstream   string     `yaml:"upstream" json:"upstream"`     // default "http://localhost:8080"
	Admin      string     `yaml:"admin" json:"admin"`           // default "127.0.0.1:7701"
	Thresholds Thresholds `yaml:"thresholds" json:"thresholds"` // default DefaultThresholds
	Ladder     Ladder     `yaml:"ladder" json:"ladder"`
	MazeBundle string     `yaml:"maze_bundle" json:"maze_bundle"` // path to maze.bundle.json; "" = built-in stub
	VouchPub   string     `yaml:"vouch_pub" json:"vouch_pub"`     // Ed25519 key for the verified-client tier; "" = gate off
}

// Ladder toggles each response step.
type Ladder struct {
	DecoyLinks bool `yaml:"decoy_links" json:"decoy_links"` // level ≥1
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
		VouchPub:   DefaultVouchPub(),
	}
}

// LoadConfig reads path (YAML) over DefaultConfig; path "" → defaults. Env overrides afterwards: PERIMETER_LISTEN, PERIMETER_UPSTREAM, PERIMETER_ADMIN, PERIMETER_MAZE, PERIMETER_VOUCH_PUB.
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
	return cfg, nil
}
