package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// mcpInstructions is sent to the client on initialize. It says what the session
// can and cannot change, so an agent does not have to guess.
const mcpInstructions = "Sentinel, one install. Read the apps, their posture, the findings and the ordered fix plan. " +
	"scan refreshes the Dragnet report for an app, and with live:true also runs a Red Team attack on its URL. " +
	"preview_fix shows a Dragnet fix and proves it on a scratch copy. apply_fix changes a folder only with dryRun:false, " +
	"only under a folder given with --write, and on a git branch by default. verify_fix re-checks a fix. " +
	"dismiss_finding marks a Dragnet false positive as dismissed by the agent, with a reason, up to 10 a session. " +
	"add_app registers a folder or URL. protect previews the Perimeter gateway config (apply_fix writes it), and measure lists " +
	"the numbers Sentinel holds, each with its source, and what is not measured. " +
	"get_fix_plan also lists protections (T-canaries, M-honest, M-trap): Tripwire marks, the honest files agents read, and a " +
	"robots trap. They are not findings and are never scored. preview_fix and apply_fix take their ids, and apply_fix writes " +
	"code only for M-trap: publishing the trap's signed content is a person's action in Sentinel, never a tool's. " +
	"submit_hardening_plan stores the hardening plan a Carbon analysis produced, with the same gates as the cloud scan, " +
	"and starts its measurement; it changes no file. maze_status reads what Maze published, whether Perimeter serves that " +
	"same signed bundle, the honest files the protected URL answers, and whether the repo leaks a trap or hidden Unicode. " +
	"The Lineup tools work a suspected copy's case: lineup_case reads it, lineup_compare runs Sentinel's comparison over what you fetched " +
	"(a folder must be inside the case folder), lineup_note stores your finding on the case, lineup_host names who hosts the suspect, and " +
	"lineup_draft_notice drafts the notice. Nothing in this session sends a notice or contacts anyone. " +
	"No tool sends source to a cloud model. The session has a call budget."

// runMCPCLI handles `sentinel-vantage mcp`: the Sentinel tools and resources
// over MCP on stdio, so any agent that speaks MCP can read the findings and the
// fix plan. Stdout carries the protocol only; every diagnostic goes to stderr.
func runMCPCLI(args []string) int {
	fset := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fset.SetOutput(os.Stderr)
	var writeRoots stringList
	fset.Var(&writeRoots, "write", "folder apply_fix may change (repeatable; with none, apply_fix refuses every folder)")
	if err := fset.Parse(args); err != nil {
		return 2
	}
	if fset.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage mcp [--write DIR]...")
		return 2
	}

	log.SetOutput(os.Stderr)
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp: open store:", err)
		return 1
	}
	defer st.Close()

	// With no --write root there is nothing apply_fix could change, so the tools
	// that change a folder are left out of the list. A Carbon analysis hand-off
	// starts the server exactly this way: read, and store the plan in Sentinel.
	readOnly := len(writeRoots) == 0
	env := &mcpEnv{
		st:         st,
		h:          coreHandler(st, events.NewBus(), emptyFS{}),
		writeRoots: writeRoots,
		readOnly:   readOnly,
	}
	instructions := mcpInstructions
	if readOnly {
		instructions += " This session is read-only: no --write folder was given, so apply_fix and verify_fix are not offered. " +
			"submit_hardening_plan stores the hardening plan in Sentinel's database and changes no file."
	}
	srv := &mcp.Server{
		Name:         "sentinel",
		Version:      version,
		Instructions: instructions,
		Tools:        env.allToolsWithLineup(),
		Resources:    env.resources(),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "mcp:", err)
		return 1
	}
	return 0
}

// stringList is a flag that may be repeated.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
