package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// runTripwireCLI handles `sentinel-vantage tripwire decode <file|dir|->`, the
// path input the core route deliberately does not accept. It prints the decoded
// JSON, so a report script can diff two runs.
//
// Canaries come from the store when it exists: an app that generated marks has
// them recorded, and a decoder that had to be told which strings to look for
// would be easier to lie with. --canary adds values by hand for a bundle made
// on another machine.
func runTripwireCLI(args []string) int {
	if len(args) == 0 || args[0] != "decode" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage tripwire decode <file|dir|-> [--canary value]... [--ledger path]")
		return 2
	}

	var (
		extra   []string
		ledgers = tripwire.LedgerPaths()
		input   string
	)
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--canary":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "tripwire: --canary needs a value")
				return 2
			}
			extra = append(extra, args[i+1])
			i++
		case "--ledger":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "tripwire: --ledger needs a path")
				return 2
			}
			ledgers = append(ledgers, args[i+1])
			i++
		default:
			if input != "" {
				fmt.Fprintln(os.Stderr, "tripwire: one input may be decoded at a time")
				return 2
			}
			input = args[i]
		}
	}
	if input == "" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage tripwire decode <file|dir|-> [--canary value]... [--ledger path]")
		return 2
	}

	canaries := extra
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "tripwire: warning: cannot read the canary store:", err)
	} else {
		defer st.Close()
		stored, err := st.AllCanaryValues(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, "tripwire: warning: cannot read the canary store:", err)
		} else {
			canaries = append(canaries, stored...)
		}
	}

	var decoded tripwire.Decoded
	if input == "-" {
		decoded, err = tripwire.DecodeLedgers(io.Reader(os.Stdin), canaries, ledgers)
	} else {
		decoded, err = tripwire.DecodePathLedgers(input, canaries, ledgers)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tripwire:", err)
		return 1
	}
	for _, skipped := range decoded.Skipped {
		fmt.Fprintf(os.Stderr, "tripwire: warning: skipped %s: larger than the decode limit\n", skipped)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(decoded); err != nil {
		fmt.Fprintln(os.Stderr, "tripwire:", err)
		return 1
	}
	return 0
}
