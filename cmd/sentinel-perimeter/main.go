// Command sentinel-perimeter runs the Sentinel gateway: a reverse proxy in front of the
// protected app with agent detection, the response ladder, and an admin API.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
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
	model, err := loadModel(*weights)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}

	secret, secretFrom, err := loadSecret()
	if err != nil {
		log.Fatalf("perimeter: secret: %v", err)
	}
	log.Printf("perimeter: cookie secret from %s", secretFrom)

	var (
		bundle     perimeter.Bundle
		bundlePath string
	)
	switch {
	case cfg.MazeBundle != "":
		bundle, err = perimeter.LoadBundle(cfg.MazeBundle)
		if err != nil {
			log.Fatalf("perimeter: %v", err)
		}
		log.Printf("perimeter: maze bundle %s", cfg.MazeBundle)
	default:
		b, p, derr := perimeter.DiscoverBundle(perimeter.DefaultMazeDir(), os.Getenv("PERIMETER_APP"))
		if derr == nil {
			bundle = b
			bundlePath = p
			log.Printf("perimeter: maze bundle %s (discovered)", p)
		} else {
			bundle = perimeter.HonestOnlyBundle(os.Getenv("PERIMETER_APP"), os.Getenv("SENTINEL_MAZE_CONTACT"))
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

	// Durable attribution. A store that cannot be opened is a warning, not a
	// failure: the gateway still protects the app, it just cannot prove later
	// which client received what, and that limitation is logged rather than
	// hidden.
	var st *store.Store
	// A re-approved bundle must take effect without a restart.
	if bundlePath != "" {
		gw.SetBundledByPath(bundlePath)
	} else if cfg.MazeBundle != "" {
		gw.SetBundledByPath(cfg.MazeBundle)
	}

	if opened, err := store.Open(store.DefaultPath()); err != nil {
		log.Printf("perimeter: attribution disabled: %v", err)
	} else {
		st = opened
		defer st.Close()
		gw.SetSink(storeSink{st: st})
		log.Printf("perimeter: attribution -> %s", store.DefaultPath())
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

	log.Printf("perimeter: model n=%d auc=%.3f", model.N, model.AUC)
	log.Printf("perimeter: proxying %s -> %s", cfg.Listen, cfg.Upstream)
	log.Printf("perimeter: admin on %s", cfg.Admin)

	errc := make(chan error, 2)
	// No WriteTimeout: SSE and the tarpit write for as long as a session lasts.
	go func() {
		srv := &http.Server{Addr: cfg.Listen, Handler: gw, ReadHeaderTimeout: 10 * time.Second}
		errc <- srv.ListenAndServe()
	}()
	// HTTPS in front of the app is how a real site is protected: a browser
	// talking to :443 never sees the gateway, and the gateway sees the requests.
	if cfg.TLSListen != "" {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			log.Fatalf("perimeter: tls_listen is set but tls_cert or tls_key is missing")
		}
		log.Printf("perimeter: https on %s (cert %s)", cfg.TLSListen, cfg.TLSCert)
		go func() {
			srv := &http.Server{
				Addr:              cfg.TLSListen,
				Handler:           gw,
				ReadHeaderTimeout: 10 * time.Second,
				// The handshake is the only place the client's real TLS stack is
				// visible. Note what it says, then let the server's own config
				// serve the certificate as usual.
				TLSConfig: &tls.Config{
					GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
						perimeter.NoteTLS(chi.Conn.RemoteAddr().String(), perimeter.FingerprintTLS(chi))
						return nil, nil
					},
				},
			}
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		}()
	}
	go func() {
		srv := &http.Server{Addr: cfg.Admin, Handler: gw.Admin(), ReadHeaderTimeout: 10 * time.Second}
		errc <- srv.ListenAndServe()
	}()
	log.Fatalf("perimeter: %v", <-errc)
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
	_ = fs.Parse(args)
	if *out == "" {
		log.Fatal("perimeter: package: -out is required")
	}
	cfg, err := perimeter.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	if err := perimeter.WritePackage(*out, cfg); err != nil {
		log.Fatalf("perimeter: %v", err)
	}
	fmt.Printf("wrote %s/{perimeter.yaml,Dockerfile,docker-compose.yml}\n", *out)
}
