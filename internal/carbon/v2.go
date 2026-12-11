package carbon

// Carbon v2 contract (docs/archive/superpowers/specs/2026-12-08-carbon-v2-design.md).
//
// Carbon v2 works on the selected app: Scan reads its folder and writes a
// hardening plan drawn from a fixed catalog, Measure builds the app on a
// throwaway copy and scores what a copier can read from what it ships, and
// Verify proves a hardened commit still builds, passes its tests and behaves
// the same. The lab benchmark (RunGo, RunJS, Summarize) is unchanged.
//
// This file holds only the shared types and the catalog ids. Each function
// named in the comments lives in its own file, owned by one builder.

import (
	"time"

	"github.com/Alejogalim/sentinel/internal/protect"
)

// Catalog ids. The planner may select and tailor these, never invent one. They
// are shared by HTTP, MCP (verify_fix itemId) and the agent prompt.
const (
	TechServerLogic   = "C-server-logic"
	TechSecrets       = "C-secrets"
	TechAPIAuthz      = "C-api-authz"
	TechAPIShape      = "C-api-shape"
	TechRateLimit     = "C-rate-limit"
	TechSourcemaps    = "C-sourcemaps"
	TechJSStrings     = "C-js-strings"
	TechJSIsolate     = "C-js-isolate"
	TechWASM          = "C-wasm"
	TechGoGarble      = "C-go-garble"
	TechRustStrip     = "C-rust-strip"
	TechTauriCore     = "C-tauri-core"
	TechElectronFuses = "C-electron-fuses"
	TechDotnetAOT     = "C-dotnet-aot"
	TechJVMR8         = "C-jvm-r8"
	TechFlutterObf    = "C-flutter-obf"
	TechPyArmor       = "C-py-pyarmor"
)

// Stack tags a technique applies to and a Profile reports.
const (
	StackWeb      = "web"  // a browser frontend that a bundler builds
	StackNode     = "node" // a Node server
	StackGo       = "go"
	StackRust     = "rust"
	StackPython   = "python"
	StackDotnet   = "dotnet"
	StackJVM      = "jvm"
	StackFlutter  = "flutter"
	StackElectron = "electron"
	StackTauri    = "tauri"
)

// Strength / risk levels, always lower-case.
const (
	LevelHigh   = "high"
	LevelMedium = "medium"
	LevelLow    = "low"
)

// Technique is one catalog entry (catalog.go: Catalog(), Technique(id), Theater()).
type Technique struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`    // plain, imperative: "Move pricing to your server"
	Why      string   `json:"why"`      // one plain sentence a non-expert reads
	Protects string   `json:"protects"` // what it stops: "AI agents reading your shipped bundle"
	Stacks   []string `json:"stacks"`   // Stack* tags; the item applies when the profile has one
	Strength string   `json:"strength"` // Level*: protection against an AI agent with a fixed budget
	Risk     string   `json:"risk"`     // Level*: chance it breaks something
	RiskNote string   `json:"riskNote"` // how it breaks: "stack traces become unreadable"
	Steps    []string `json:"steps"`    // generic guidance the agent prompt carries
	Verify   []string `json:"verify"`   // gate names that prove it: "build", "tests", "smoke"
}

// Command is a build or test command read from the project's own manifests,
// never invented. Dir is root-relative ("" or "." for the root).
type Command struct {
	Dir    string `json:"dir"`
	Run    string `json:"run"`    // "npm run build", "go build ./cmd/api", "go test ./..."
	Source string `json:"source"` // where it was read: "web/package.json scripts.build", "Makefile build"
}

// Serve is how the built app runs locally, read from the project (Makefile run
// target, package.json start/preview script, a Go main's flag defaults). The
// smoke gate starts it on a copy on a free port: AddrFlag ("-addr") is passed
// "127.0.0.1:<port>", PortFlag ("--port") or PortEnv ("PORT") gets "<port>".
// Port is the default port the project uses, 0 when unknown. WebDir is the
// root-relative build output the server serves ("" when the server serves none).
type Serve struct {
	Command
	Port     int    `json:"port"`
	AddrFlag string `json:"addrFlag,omitempty"`
	PortFlag string `json:"portFlag,omitempty"`
	PortEnv  string `json:"portEnv,omitempty"`
	WebDir   string `json:"webDir,omitempty"`
}

// Profile is the stack of the app (profile.go: Detect(root) Profile).
type Profile struct {
	protect.Profile
	Stacks    []string  `json:"stacks"`    // Stack* tags found, sorted
	Languages []string  `json:"languages"` // "ts","js","go","rust","python","csharp","java","kotlin","dart"
	Build     []Command `json:"build"`
	Test      []Command `json:"test"`
	Serve     []Serve   `json:"serve"` // how the app runs locally, for the smoke gate; empty when unknown
}

// CrownJewel is code worth protecting: pricing, scoring, licensing, gating,
// proprietary algorithms. Client is true when it ships to the client (browser
// bundle, desktop renderer, app binary), which is what a copier reads.
type CrownJewel struct {
	File   string `json:"file"` // root-relative
	Line   int    `json:"line"`
	Name   string `json:"name"` // function / module name
	Why    string `json:"why"`
	Client bool   `json:"client"`
}

// Evidence ties a plan item to the project: the file and line that make it apply.
type Evidence struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
	Note string `json:"note"`
}

// Item statuses.
const (
	ItemPlanned   = "planned"
	ItemVerified  = "verified"  // every gate passed after the change
	ItemBrokeApp  = "broke_app" // a gate failed; the agent reverts the commit
	ItemSkipped   = "skipped"
	ItemStillOpen = "still_open" // the gates pass but the change is not there yet
)

// Item is one tailored plan entry. Strength/Risk/Protects come from the catalog;
// Why, Steps, Evidence and Files are tailored to this project.
type Item struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Why      string     `json:"why"`
	Protects string     `json:"protects"`
	Strength string     `json:"strength"`
	Risk     string     `json:"risk"`
	RiskNote string     `json:"riskNote"`
	Evidence []Evidence `json:"evidence"` // at least one; items without evidence are dropped
	Files    []string   `json:"files"`    // files the change is expected to touch
	Steps    []string   `json:"steps"`    // concrete steps for this project
	Verify   []string   `json:"verify"`
	Status   string     `json:"status"`
	Detail   string     `json:"detail,omitempty"` // last verify detail
}

// Rejected is a technique the plan does not recommend, and why, in one plain sentence.
type Rejected struct {
	ID     string `json:"id"` // catalog id, or a theater id like "minify-only"
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

// Plan origins.
const (
	OriginAI       = "ai"
	OriginTemplate = "template"
	OriginAgent    = "agent" // written by the user's coding agent via MCP submit_hardening_plan
)

// Plan is what Scan writes (scan.go:
// Scan(ctx, app store.App, client ai.Client, model string, progress Progress) (Plan, error)).
// A nil client, or a model that fails, gives the template plan with AIError set;
// Scan only errors when the folder cannot be read.
type Plan struct {
	AppID       int64        `json:"appId"`
	Commit      string       `json:"commit,omitempty"` // git HEAD at scan time; the baseline Verify compares against
	Profile     Profile      `json:"profile"`
	CrownJewels []CrownJewel `json:"crownJewels"`
	Items       []Item       `json:"items"` // at most 6, ordered by protection per unit of breakage
	Rejected    []Rejected   `json:"rejected"`
	Read        []string     `json:"read"` // every file whose content was sent to the model
	SentBytes   int          `json:"sentBytes"`
	Origin      string       `json:"origin"`
	Model       string       `json:"model,omitempty"`
	Agent       string       `json:"agent,omitempty"`    // "claude" | "codex" | "opencode" when Origin is "agent"
	AIError     string       `json:"aiError,omitempty"`  // one plain sentence a user reads; never a raw provider error
	AIDetail    string       `json:"aiDetail,omitempty"` // the raw technical cause, shown only in a disclosure
	Summary     string       `json:"summary"`            // two plain sentences: what is exposed and what to do first
	Created     time.Time    `json:"created"`
}

// Progress reports a step of a long job: step is a stable id ("detect", "read",
// "plan", "build", "measure", "tests", "smoke"), detail a plain sentence.
// It may be nil.
type Progress func(step, detail string)

// Leak kinds.
const (
	LeakSourcemap = "sourcemap"
	LeakSecret    = "secret"
	LeakDebug     = "debug"
)

// Leak is a blueprint shipped with the artifact.
type Leak struct {
	Kind   string `json:"kind"`
	File   string `json:"file"` // path inside the build output
	Detail string `json:"detail"`
}

// Components are 0-100, lower is better: the share of the ground truth a copier
// can read from the shipped artifact.
type Components struct {
	Logic int `json:"logic"` // crown-jewel functions whose body ships
	Names int `json:"names"` // sensitive identifiers found in the artifact
	Text  int `json:"text"`  // business strings found in the artifact
}

// Counts back Components with the raw numbers, so the screen never shows a
// percentage without its n.
type Counts struct {
	LogicTotal   int `json:"logicTotal"`
	LogicShipped int `json:"logicShipped"`
	NamesTotal   int `json:"namesTotal"`
	NamesFound   int `json:"namesFound"`
	TextTotal    int `json:"textTotal"`
	TextFound    int `json:"textFound"`
}

// BuildInfo is the build a measurement read.
type BuildInfo struct {
	Ran     bool    `json:"ran"`
	Command string  `json:"command"`
	Seconds float64 `json:"seconds"`
	Bytes   int64   `json:"bytes"` // total size of the shipped output
	Files   int     `json:"files"`
	Reason  string  `json:"reason,omitempty"` // why it did not run
}

// Bands for the headline exposure.
const (
	BandLow      = "low"       // < 25
	BandModerate = "moderate"  // 25-59
	BandHigh     = "high"      // 60-84
	BandVeryHigh = "very_high" // >= 85
)

// Measurement is what Measure stores (measure.go:
// Measure(ctx, app store.App, plan Plan, ref string, progress Progress) (Measurement, error)).
// ref "" measures the working tree; otherwise a git ref/commit checked out on a copy.
// exposure = round to 5 of 0.4*logic + 0.3*names + 0.3*text; any leak floors it at 60.
// When the build did not run, Built.Ran is false, Exposure is -1 and Band is "".
type Measurement struct {
	ID         int64      `json:"id"`
	AppID      int64      `json:"appId"`
	Commit     string     `json:"commit,omitempty"`
	Dirty      bool       `json:"dirty"` // working tree had uncommitted changes
	Built      BuildInfo  `json:"built"`
	Exposure   int        `json:"exposure"`
	Band       string     `json:"band"`
	Components Components `json:"components"`
	Counts     Counts     `json:"counts"`
	Leaks      []Leak     `json:"leaks"`
	Created    time.Time  `json:"created"`
}

// Gate names and statuses.
const (
	GateBuild   = "build"
	GateTests   = "tests"
	GateSmoke   = "smoke"
	GatePackage = "package"

	GatePass       = "pass"
	GateFail       = "fail"
	GateSkipped    = "skipped"     // nothing to run (no tests found): never counted as a pass
	GateNotChecked = "not_checked" // out of scope for v1 (packaged desktop launch)
)

// Gate is one verification check.
type Gate struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Detail  string   `json:"detail"` // plain sentence: "48 of 48 tests passed", "2 new console errors on /quotes"
	Command string   `json:"command,omitempty"`
	Seconds float64  `json:"seconds"`
	Passed  int      `json:"passed,omitempty"`
	Total   int      `json:"total,omitempty"`
	Errors  []string `json:"errors,omitempty"` // at most 10 lines a person can act on
}

// Verdicts for one item.
const (
	VerdictClosed       = "closed"
	VerdictStillOpen    = "still_open"
	VerdictBrokeApp     = "broke_app"
	VerdictCannotVerify = "cannot_verify"
)

// ItemVerdict is one plan item after Verify.
type ItemVerdict struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Detail  string `json:"detail"`
}

// VerifyResult is what Verify returns (verify.go:
// Verify(ctx, app store.App, plan Plan, ids []string, progress Progress) (VerifyResult, error)).
// It compares plan.Commit (baseline) against the working tree: gates run on both
// where a difference is the point (tests, smoke), and the hardened side's
// Measurement is attached when its build ran.
type VerifyResult struct {
	AppID       int64         `json:"appId"`
	Base        string        `json:"base"`
	Head        string        `json:"head"`
	Gates       []Gate        `json:"gates"`
	Items       []ItemVerdict `json:"items"`
	OK          bool          `json:"ok"` // every gate pass or skipped/not_checked, none fail
	Measurement *Measurement  `json:"measurement,omitempty"`
	Created     time.Time     `json:"created"`
}
