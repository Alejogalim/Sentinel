// Command sentinel-perimeter runs the Sentinel gateway: a reverse proxy in front of the
// protected app with agent detection, the response ladder, and an admin API.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			runServe(args[1:])
			return
		case "train":
			runTrain(args[1:])
			return
		case "package":
			runPackage(args[1:])
			return
		}
	}
	runServe(args)
}

// runServe starts the proxy and the admin API.
func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to perimeter.yaml (empty = defaults)")
	weights := fs.String("weights", "", "trained weights JSON (empty = built-in prior)")
	record := fs.String("record", "", "append labeled samples to this JSONL file")
	label := fs.String("label", "", "label for -record: human or agent")
	_ = fs.Parse(args)

	cfg, err := perimeter.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	// A packaged deployment has one writable volume; put the store and the
	// cookie secret there unless the operator pinned them through the env.
	applyDataDir(cfg)
	adminTLS := cfg.AdminTLS.Cert != "" && cfg.AdminTLS.Key != ""
	if cfg.AdminToken == "" && !adminLoopback(cfg.Admin) {
		log.Fatalf("perimeter: the admin API listens on %s without an admin_token; "+
			"set admin_token, or keep the admin address on loopback", cfg.Admin)
	}
	if cfg.AdminToken != "" && !adminTLS && !adminLoopback(cfg.Admin) {
		log.Fatalf("perimeter: admin_token is set but the admin API listens on %s without TLS; "+
			"set admin_tls.cert and admin_tls.key, or keep the admin address on loopback", cfg.Admin)
	}
	model, err := loadModel(*weights)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}

	secret, secretFrom, err := loadSecret()
	if err != nil {
		log.Fatalf("perimeter: secret: %v", err)
	}
	log.Printf("perimeter: cookie secret from %s", secretFrom)

	var bundle perimeter.Bundle
	switch {
	case cfg.MazeBundle != "":
		bundle, err = perimeter.LoadBundle(cfg.MazeBundle)
		if err != nil {
			log.Fatalf("perimeter: %v", err)
		}
		log.Printf("perimeter: maze bundle %s", cfg.MazeBundle)
	default:
		b, p, derr := perimeter.DiscoverBundle(perimeter.DefaultMazeDir(), cfg.App)
		if derr == nil {
			bundle = b
			log.Printf("perimeter: maze bundle %s (discovered)", p)
		} else {
			bundle = perimeter.HonestOnlyBundleFor(cfg.App, os.Getenv("SENTINEL_MAZE_CONTACT"), cfg.PublicURL)
			log.Printf("perimeter: honest notices only: %v (set PERIMETER_APP and approve a bundle in Vantage to serve decoys)", derr)
		}
	}

	var rec *perimeter.Recorder
	if *record != "" || *label != "" {
		if *record == "" || *label == "" {
			log.Fatal("perimeter: -record and -label must be set together")
		}
		rec, err = perimeter.NewRecorder(*record, *label)
		if err != nil {
			log.Fatalf("perimeter: %v", err)
		}
		defer rec.Close()
	}

	bus := events.NewBus()
	gw, err := perimeter.NewGateway(cfg, model, perimeter.NewKeyer(secret), bus, bundle, rec)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	// -config names the file PUT /config saves to; without it the change stays
	// in memory and the answer says saved:false.
	if *cfgPath != "" {
		gw.SetConfigPath(*cfgPath)
	}

	// A republished bundle is picked up without a restart: the operator approves
	// in Vantage, and the gateway verifies and swaps the file on its own.
	go gw.WatchBundle(context.Background(), perimeter.DefaultMazeDir(), cfg.MazeBundle, cfg.App, 0)

	// Durable attribution. A store that cannot be opened is a warning, not a
	// failure: the gateway still protects the app, it just cannot prove later
	// which client received what, and that limitation is logged rather than
	// hidden.
	var st *store.Store
	dbPath := store.DefaultPath()
	if opened, err := store.Open(dbPath); err != nil {
		log.Printf("perimeter: attribution disabled: %v", err)
	} else {
		st = opened
		defer st.Close()
		gw.SetSink(storeSink{st: st})
		log.Printf("perimeter: attribution -> %s", dbPath)
	}

	// Recognition outlives the process; retention bounds the address it uses.
	loadReputation(gw, st, cfg, time.Now())
	sweepRetention(st, cfg)
	if st != nil && cfg.Retention.Days > 0 {
		go func() {
			for {
				time.Sleep(6 * time.Hour)
				sweepRetention(st, cfg)
			}
		}()
	}

	if cfg.Alerts.WebhookURL != "" {
		// Alerts are the gateway's own: they keep firing while the desktop is
		// closed, which is the whole point of running Perimeter on the server.
		// Log the host only: the URL can carry a secret token.
		go perimeter.NewAlerter(gw, bus, cfg).Run(context.Background())
		log.Printf("perimeter: webhook alerts -> %s (at most one per client every %d min)", webhookHost(cfg.Alerts.WebhookURL), cfg.Alerts.MinIntervalMinutes)
	}

	log.Printf("perimeter: app %q, public url %s", cfg.App, cfg.PublicURL)
	log.Printf("perimeter: model n=%d auc=%.3f", model.N, model.AUC)
	log.Printf("perimeter: proxying %s -> %s", cfg.Listen, cfg.Upstream)
	log.Printf("perimeter: admin on %s (auth on=%t, tls on=%t)", cfg.Admin, cfg.AdminToken != "", adminTLS)

	errc := make(chan error, 2)
	// No WriteTimeout: SSE and the tarpit write for as long as a session lasts.
	go func() {
		srv := &http.Server{Addr: cfg.Listen, Handler: gw, ReadHeaderTimeout: 10 * time.Second}
		errc <- srv.ListenAndServe()
	}()
	go func() {
		srv := &http.Server{Addr: cfg.Admin, Handler: gw.Admin(), ReadHeaderTimeout: 10 * time.Second}
		if adminTLS {
			errc <- srv.ListenAndServeTLS(cfg.AdminTLS.Cert, cfg.AdminTLS.Key)
			return
		}
		errc <- srv.ListenAndServe()
	}()
	log.Fatalf("perimeter: %v", <-errc)
}

// webhookHost is the webhook's host for logs; the full URL may carry a secret.
func webhookHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "webhook"
	}
	return u.Host
}

// loadModel returns the trained weights at path, or the built-in prior.
func loadModel(path string) (*perimeter.Model, error) {
	if path == "" {
		return perimeter.DefaultModel(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m perimeter.Model
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// runTrain fits a model from labeled samples and writes its JSON.
func runTrain(args []string) {
	fs := flag.NewFlagSet("train", flag.ExitOnError)
	from := fs.String("from", "data/sessions.jsonl", "labeled samples (JSONL)")
	out := fs.String("out", "internal/perimeter/weights.json", "model output path")
	_ = fs.Parse(args)

	samples, err := readSamples(*from)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	model, err := perimeter.Train(samples)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}

	human, agent := map[string]bool{}, map[string]bool{}
	for _, s := range samples {
		switch s.Label {
		case "human":
			human[s.Session] = true
		case "agent":
			agent[s.Session] = true
		}
	}
	fmt.Printf("samples=%d sessions(human)=%d sessions(agent)=%d AUC=%.3f\n", len(samples), len(human), len(agent), model.AUC)

	b, err := json.MarshalIndent(model, "", "  ")
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		log.Fatalf("perimeter: %v", err)
	}
}

// readSamples reads a JSONL sample file.
func readSamples(path string) ([]perimeter.Sample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []perimeter.Sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var s perimeter.Sample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, fmt.Errorf("sample line %d: %w", len(out)+1, err)
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// runPackage writes a self-hosting package into a directory.
func runPackage(args []string) {
	fs := flag.NewFlagSet("package", flag.ExitOnError)
	out := fs.String("out", "", "output directory (required)")
	cfgPath := fs.String("config", "", "path to perimeter.yaml (empty = defaults)")
	adminHost := fs.String("admin-host", "", "host name or IP the desktop dials for the admin API (SAN of the admin cert)")
	bundle := fs.String("bundle", "", "signed Maze bundle to ship (empty = none)")
	_ = fs.Parse(args)
	if *out == "" {
		log.Fatal("perimeter: package: -out is required")
	}
	cfg, err := perimeter.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	res, err := perimeter.WritePackage(*out, cfg, perimeter.PackageOptions{AdminHost: *adminHost, BundlePath: *bundle})
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	for _, name := range res.Files {
		fmt.Printf("wrote %s\n", filepath.Join(*out, name))
	}
	fmt.Printf("\nadmin token (paste in Sentinel → Live → Perimeter): %s\n", res.Token)
	fmt.Printf("admin certificate SHA-256: %s\n", res.CertSHA256)
	fmt.Printf("\nnext: edit upstream in %s, then docker compose up -d there.\n", filepath.Join(*out, "perimeter.yaml"))
}
