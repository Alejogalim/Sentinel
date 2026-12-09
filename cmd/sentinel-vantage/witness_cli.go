package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/witness"
)

// runWitnessCLI handles `sentinel-vantage witness verify <file> [--self] [--root dir | --url u]`
// before Wails starts, so the same binary that shows the badge can prove it in a terminal or a script.
func runWitnessCLI(args []string) int {
	if len(args) > 0 && args[0] == "evidence" {
		return runWitnessEvidenceCLI(args[1:])
	}
	if len(args) > 0 && args[0] == "pack" {
		return runWitnessPackCLI(args[1:])
	}
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage witness verify <file> [--self] [--root DIR | --url URL] [--offline]")
		fmt.Fprintln(os.Stderr, "       sentinel-vantage witness pack <file.zip>")
		fmt.Fprintln(os.Stderr, "       sentinel-vantage witness evidence --app <id|name> (--root DIR | --url URL | --text FILE)")
		return 2
	}
	// Flags may come before or after the file: `flag` stops at the first
	// positional argument, so split them out first. Only root/url take a value;
	// --self and --offline are booleans and must not swallow the file name.
	valueFlags := map[string]bool{"--root": true, "-root": true, "--url": true, "-url": true}
	var flags, positional []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		flags = append(flags, a)
		if strings.Contains(a, "=") || !valueFlags[a] {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}

	fs := flag.NewFlagSet("witness verify", flag.ContinueOnError)
	self := fs.Bool("self", false, "check only the proof file: bundle integrity, timestamp and log (no folder needed)")
	root := fs.String("root", "", "folder the bundle was taken from; when given, also compare today's files")
	urlFlag := fs.String("url", "", "URL the bundle was taken from; when given, also compare today's page")
	offline := fs.Bool("offline", false, "do not use the network; still checks the proof file, timestamp and offline log proof (a --url is still fetched)")
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage witness verify <file> [--self] [--root DIR | --url URL] [--offline]")
		return 2
	}

	b, err := witness.Load(positional[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness:", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	compare := !*self && (*root != "" || *urlFlag != "")
	var current witness.Subject
	if compare {
		if b.Subject.Kind == "url" {
			if *urlFlag == "" {
				fmt.Fprintln(os.Stderr, "witness: this bundle is for a URL; pass --url (or --self to check the proof alone)")
				return 2
			}
			current, err = witness.SnapshotURL(ctx, *urlFlag)
		} else {
			if *root == "" {
				fmt.Fprintln(os.Stderr, "witness: this bundle is for a folder; pass --root (or --self to check the proof alone)")
				return 2
			}
			current, err = witness.SnapshotFolder(ctx, *root)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "witness: could not read the app to compare it:", err)
			fmt.Fprintln(os.Stderr, "witness: the proof itself can still be checked with --self")
			return 1
		}
	}

	var res witness.VerifyResult
	switch {
	case *offline && compare:
		res = offlineResult(b)
		res.SubjectChecked = true
		res.MatchesCurrent, res.Changed = witness.CompareSubject(b, current)
	case *offline:
		res = offlineResult(b)
	case compare:
		res = witness.Verify(ctx, b, current)
	default:
		res = witness.VerifyBundle(ctx, b)
	}

	fmt.Printf("bundle   %s\n", positional[0])
	fmt.Printf("subject  %s (%s)\n", b.Subject.Name, b.Subject.Kind)
	fmt.Printf("created  %s\n", b.Created)
	fmt.Printf("digest   %s\n", b.Digest)
	if at, ok := witness.AttestedTime(b); ok {
		if res.TSA {
			fmt.Printf("signed   %s (%s)\n", at, authorityName(b.TSA.URL))
		} else {
			fmt.Printf("timestamp %s (%s) — not verified\n", at, authorityName(b.TSA.URL))
		}
	}
	fmt.Printf("proof    %s\n", check(res.Digest))
	if !res.SubjectChecked {
		fmt.Printf("files    not compared (pass --root or --url to compare today's app)\n")
	} else if res.MatchesCurrent {
		fmt.Printf("files    ok\n")
	} else {
		fmt.Printf("files    changed (%d)\n", len(res.Changed))
	}
	fmt.Printf("time     %s\n", check(res.TSA))
	if *offline {
		if b.Rekor != nil && (b.Rekor.Body == "" || b.Rekor.PublicKey == "") {
			fmt.Printf("log      unverifiable offline (legacy entry)\n")
		} else {
			fmt.Printf("log      %s (offline; checked from the proof it carries)\n", check(res.Rekor))
		}
	} else {
		fmt.Printf("log      %s\n", check(res.Rekor))
	}
	for _, p := range res.Problems {
		fmt.Printf("problem  %s\n", p)
	}
	for _, f := range res.Changed {
		fmt.Printf("changed  %s\n", f)
	}
	if res.OK && (!res.SubjectChecked || res.MatchesCurrent) {
		fmt.Println("VERIFIED")
		return 0
	}
	if res.OK {
		fmt.Println("PROOF VERIFIED — THE APP HAS CHANGED SINCE")
		return 1
	}
	fmt.Println("NOT VERIFIED")
	return 1
}

// offlineResult checks the bundle and the timestamp without the network, and
// uses the log proof carried inside the bundle. It is the recipient's command.
func offlineResult(b witness.Bundle) witness.VerifyResult {
	return witness.VerifyProofOffline(b)
}

// authorityName turns a timestamp endpoint into the name a person recognises.
func authorityName(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return "timestamp authority"
	}
	switch u.Hostname() {
	case "freetsa.org":
		return "FreeTSA"
	case "timestamp.digicert.com":
		return "DigiCert"
	case "timestamp.sectigo.com":
		return "Sectigo"
	default:
		return u.Hostname()
	}
}

func check(ok bool) string {
	if ok {
		return "ok"
	}
	return "FAILED"
}
