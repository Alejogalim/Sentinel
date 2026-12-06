// Package carbon is hardening and before/after measurement (lead).
package carbon

import "time"

// RunLog is one measured run. Every number Carbon shows comes from one of these,
// stored as JSON under docs/results/carbon/ (or SENTINEL_CARBON_RESULTS).
// File name: <started UTC 20061202T150405Z>-<kind>-<target>-<variant>-<n>.json
type RunLog struct {
	V        int        `json:"v"`       // 2; v1 logs predate the review fixes and are ignored
	Kind     string     `json:"kind"`    // "go" | "js"
	Target   string     `json:"target"`  // e.g. "sentinel-perimeter", "tradequote-pricing"
	Variant  string     `json:"variant"` // "plain" | "hardened"
	N        int        `json:"n"`       // run index within a batch, 1-based
	Started  time.Time  `json:"started"`
	Finished time.Time  `json:"finished"`
	Tool     Tool       `json:"tool"`
	Go       *GoMetrics `json:"go,omitempty"`
	JS       *JSMetrics `json:"js,omitempty"`
	Error    string     `json:"error,omitempty"` // the run could not measure; never counted
}

// Tool is what produced the artifact: go build / garble / javascript-obfuscator.
type Tool struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Args    []string `json:"args"`
}

// GoMetrics: what a reverse engineer recovers from the binary with standard tools.
type GoMetrics struct {
	SizeBytes        int64   `json:"sizeBytes"`
	Symbols          int     `json:"symbols"`          // go tool nm entries
	SourceNames      int     `json:"sourceNames"`      // distinct module func/type names not present in the baseline build
	NamesRecovered   int     `json:"namesRecovered"`   // of SourceNames, found in the binary bytes
	SourceStrings    int     `json:"sourceStrings"`    // distinct module string literals (>= 6 chars) not present in the baseline build
	StringsRecovered int     `json:"stringsRecovered"` // of SourceStrings, found in the binary bytes
	BaselineExcluded int     `json:"baselineExcluded"` // names+strings dropped because a deps-only build already contains them
	BuildSeconds     float64 `json:"buildSeconds"`
}

// JSMetrics: an AI model asked to rebuild the pricing function from the shipped bundle.
type JSMetrics struct {
	BundleBytes int    `json:"bundleBytes"`
	Model       string `json:"model"`
	Vectors     int    `json:"vectors"` // 50
	Passed      int    `json:"passed"`  // vectors the reconstruction got exactly right
	Success     bool   `json:"success"` // Passed == Vectors
	MaxTokens   int    `json:"maxTokens"`
	// BudgetExhausted: the model hit MaxTokens or the deadline before answering.
	// TokensOut is then a lower bound (>= the usage the provider reported, or MaxTokens).
	BudgetExhausted bool    `json:"budgetExhausted"`
	TokensIn        int     `json:"tokensIn"`
	TokensOut       int     `json:"tokensOut"`
	Seconds         float64 `json:"seconds"`
}
