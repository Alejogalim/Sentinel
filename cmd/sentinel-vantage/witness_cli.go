package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/witness"
)

// runWitnessCLI handles `sentinel-vantage witness verify <file> [--root dir] [--url u]`
// before Wails starts, so the same binary that shows the badge can prove it in a
// terminal or a script.
func runWitnessCLI(args []string) int {
	if len(args) > 0 && args[0] == "evidence" {
		return runWitnessEvidenceCLI(args[1:])
	}
	if len(args) > 0 && args[0] == "pack" {
		return runWitnessPackCLI(args[1:])
	}
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage witness verify <file> [--root DIR | --url URL]")
		fmt.Fprintln(os.Stderr, "       sentinel-vantage witness pack <file.zip>")
		fmt.Fprintln(os.Stderr, "       sentinel-vantage witness evidence --app <id|name> (--root DIR | --url URL | --text FILE)")
		return 2
	}
	// Flags may come before or after the file: `flag` stops at the first
	// positional argument, so split them out first.
	var flags, positional []string
	for i := 0; i < len(args)-1; i++ {
		a := args[i+1]
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+2 < len(args) {
				flags = append(flags, args[i+2])
				i++
			}
			continue
		}
		positional = append(positional, a)
	}

	fs := flag.NewFlagSet("witness verify", flag.ContinueOnError)
	root := fs.String("root", ".", "folder the bundle was taken from")
	url := fs.String("url", "", "URL the bundle was taken from (for URL bundles)")
	offline := fs.Bool("offline", false, "skip the transparency log (it needs the network); still checks content and the timestamp")
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage witness verify <file> [--root DIR | --url URL]")
		return 2
	}

	b, err := witness.Load(positional[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness:", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var current witness.Subject
	switch b.Subject.Kind {
	case "url":
		if *url == "" {
			fmt.Fprintln(os.Stderr, "witness: this bundle is for a URL; pass --url")
			return 2
		}
		current, err = witness.SnapshotURL(ctx, *url)
	default:
		current, err = witness.SnapshotFolder(ctx, *root)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "witness:", err)
		return 1
	}

	var res witness.VerifyResult
	if *offline {
		// The timestamp check needs no network: the FreeTSA certificates are
		// embedded. That is exactly the "verifies offline" half of the proof.
		res = witness.CheckSubject(b, current)
		ok, problems := witness.VerifyTSA(b)
		res.TSA = ok
		res.Problems = append(res.Problems, problems...)
		res.OK = res.Digest && res.TSA
	} else {
		res = witness.Verify(ctx, b, current)
	}
	fmt.Printf("bundle   %s\n", positional[0])
	fmt.Printf("subject  %s (%s)\n", b.Subject.Name, b.Subject.Kind)
	fmt.Printf("created  %s\n", b.Created)
	fmt.Printf("digest   %s\n", b.Digest)
	fmt.Printf("content  %s\n", check(res.Digest))
	fmt.Printf("freetsa  %s\n", check(res.TSA))
	if *offline {
		fmt.Printf("rekor    skipped (offline)\n")
	} else {
		fmt.Printf("rekor    %s\n", check(res.Rekor))
	}
	for _, p := range res.Problems {
		fmt.Printf("problem  %s\n", p)
	}
	for _, f := range res.Changed {
		fmt.Printf("changed  %s\n", f)
	}
	if res.OK {
		fmt.Println("VERIFIED")
		return 0
	}
	fmt.Println("NOT VERIFIED")
	return 1
}

func check(ok bool) string {
	if ok {
		return "ok"
	}
	return "FAILED"
}
