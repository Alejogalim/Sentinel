package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/evidence"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// runWitnessEvidenceCLI handles `sentinel-vantage witness evidence`, the headless
// form of the Evidence pack: the same builder the route uses, so a script can
// produce and verify the artifact the UI shows.
//
// Usage:
//
//	sentinel-vantage witness evidence --app <id|name> --root <dir> [--out pack.zip] [--json]
//	sentinel-vantage witness evidence --app <id|name> --url <url>  [--out pack.zip] [--json]
//	sentinel-vantage witness evidence --app <id|name> --text <file> [--out pack.zip] [--json]
func runWitnessEvidenceCLI(args []string) int {
	fs := flag.NewFlagSet("witness evidence", flag.ContinueOnError)
	appRef := fs.String("app", "", "app id or name (required)")
	root := fs.String("root", "", "suspect source folder to decode")
	target := fs.String("url", "", "suspect URL to decode")
	textFile := fs.String("text", "", "file holding a pasted sample to decode")
	out := fs.String("out", "", "write the pack here instead of the evidence directory")
	asJSON := fs.Bool("json", false, "print the manifest as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *appRef == "" {
		fmt.Fprintln(os.Stderr, "witness evidence: --app is required")
		return 2
	}
	set := 0
	for _, v := range []string{*root, *target, *textFile} {
		if strings.TrimSpace(v) != "" {
			set++
		}
	}
	if set != 1 {
		fmt.Fprintln(os.Stderr, "witness evidence: give exactly one of --root, --url, --text")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence:", err)
		return 1
	}
	defer st.Close()

	app, err := findApp(ctx, st, *appRef)
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence:", err)
		return 1
	}
	cans, err := tripwire.ListForDecode(ctx, st, app.ID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence:", err)
		return 1
	}

	opts := evidence.Options{
		App:          app,
		Canaries:     tripwire.Values(cans),
		LedgerPath:   tripwire.LedgerPath(),
		LedgerPaths:  tripwire.LedgerPaths(),
		SessionsFrom: func(ids []string) (map[string]store.Attribution, error) { return st.AttributionByID(ctx, ids) },
	}
	// The newest bundle is the one that proves the marks existed most recently;
	// without one the pack says so in its warnings rather than refusing.
	if records, err := st.ListWitness(ctx, app.ID); err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence:", err)
		return 1
	} else if len(records) > 0 {
		opts.BundleJSON = []byte(records[0].Bundle)
	}

	var pack evidence.Pack
	switch {
	case *root != "":
		opts.Suspect = evidence.Suspect{Root: *root}
		pack, err = evidence.Build(opts)
	case *target != "":
		opts.Suspect = evidence.Suspect{URL: *target}
		pack, err = evidence.Build(opts)
	default:
		sample, rerr := os.ReadFile(*textFile)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "witness evidence:", rerr)
			return 1
		}
		opts.Suspect = evidence.Suspect{Text: true}
		pack, err = evidence.BuildText(opts, sample)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence:", err)
		return 1
	}

	path := strings.TrimSpace(*out)
	if path == "" {
		id, err := evidence.Save(evidence.DefaultDir(), pack)
		if err != nil {
			fmt.Fprintln(os.Stderr, "witness evidence:", err)
			return 1
		}
		path = evidence.DefaultDir() + "/" + id + ".zip"
	} else if err := os.WriteFile(path, pack.Zip, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence:", err)
		return 1
	}

	if *asJSON {
		b, _ := json.MarshalIndent(pack.Manifest, "", "  ")
		fmt.Println(string(b))
	}
	res, err := evidence.Verify(pack.Zip)
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness evidence: verify:", err)
		return 1
	}
	fmt.Printf("pack     %s\n", path)
	fmt.Printf("app      %s (id %d)\n", pack.Manifest.App.Name, pack.Manifest.App.ID)
	fmt.Printf("suspect  %s\n", pack.Manifest.Suspect.Describe())
	fmt.Printf("sessions %d\n", len(pack.Manifest.Sessions))
	fmt.Printf("canaries %d found %d\n", len(pack.Manifest.Canaries), len(pack.Manifest.Decoded.Hits))
	fmt.Printf("chain    %s\n", chainWord(pack.Manifest.Chain.OK))
	fmt.Printf("signed   %s\n", check(res.Sig))
	for _, w := range pack.Manifest.Warnings {
		fmt.Printf("warning  %s\n", w)
	}
	if !res.OK {
		for _, p := range res.Problems {
			fmt.Printf("problem  %s\n", p)
		}
		fmt.Println("NOT VERIFIED")
		return 1
	}
	fmt.Println("VERIFIED")
	return 0
}

func chainWord(ok bool) string {
	if ok {
		return "ok"
	}
	return "BROKEN"
}

// runWitnessPackCLI verifies an evidence pack from its file alone: no store, no
// network, no Sentinel install. That is the property the artifact is for — a
// lawyer or a platform's trust-and-safety team can run it.
func runWitnessPackCLI(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage witness pack <file.zip>")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness pack:", err)
		return 1
	}
	res, err := evidence.Verify(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness pack:", err)
		return 1
	}
	fmt.Printf("app      %s\n", res.App)
	fmt.Printf("created  %s\n", res.Created)
	fmt.Printf("sessions %d\n", res.Sessions)
	fmt.Printf("items    %s\n", check(res.Items))
	fmt.Printf("chain    %s\n", check(res.Chain))
	fmt.Printf("signature %s\n", check(res.Sig))
	for _, p := range res.Problems {
		fmt.Printf("problem  %s\n", p)
	}
	if res.OK {
		fmt.Println("VERIFIED")
		return 0
	}
	fmt.Println("NOT VERIFIED")
	return 1
}
