package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/Alejogalim/sentinel/internal/maze"
)

// runMazeCLI handles `sentinel-vantage maze verify <bundle.json>`.
func runMazeCLI(args []string) int {
	if len(args) < 2 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage maze verify <bundle.json> [--pub key.pem]")
		return 2
	}
	pubPath := ""
	for i := 1; i < len(args); i++ {
		if args[i] == "--pub" && i+1 < len(args) {
			pubPath = args[i+1]
			i++
		}
	}
	file := args[1]
	if file == "--pub" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage maze verify <bundle.json> [--pub key.pem]")
		return 2
	}

	b, err := maze.Load(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "maze:", err)
		return 1
	}

	var pub any
	if pubPath != "" {
		body, err := os.ReadFile(pubPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "maze:", err)
			return 1
		}
		block, _ := pem.Decode(body)
		if block == nil {
			fmt.Fprintln(os.Stderr, "maze: public key is not PEM")
			return 1
		}
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			fmt.Fprintln(os.Stderr, "maze:", err)
			return 1
		}
	} else {
		key, err := maze.LoadOrCreateKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "maze:", err)
			return 1
		}
		pub = key.Public()
	}

	fmt.Printf("bundle    %s\n", file)
	fmt.Printf("app       %s\n", b.App)
	fmt.Printf("rotation  %s\n", b.Rotation)
	fmt.Printf("files     %d\n", len(b.Files))
	fmt.Printf("decoys    %d\n", len(b.Decoys))
	fmt.Printf("canaries  ")
	for i, d := range b.Decoys {
		if i > 0 {
			fmt.Print(", ")
		}
		fmt.Print(d.Canary)
	}
	fmt.Println()

	edPub, ok := pub.(ed25519.PublicKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "maze: public key is not Ed25519")
		return 1
	}
	if err := maze.VerifyBundle(b, edPub); err != nil {
		fmt.Printf("signature  FAILED (%v)\n", err)
		fmt.Println("NOT VERIFIED")
		return 1
	}
	fmt.Println("signature  ok")
	fmt.Println("VERIFIED")
	return 0
}
