package perimeter

import (
	"encoding/json"
	"fmt"
	"os"
)

// Bundle is a Maze decoy bundle (WORKFLOW.md contract).
type Bundle struct {
	V         int               `json:"v"`
	App       string            `json:"app"`
	Rotation  string            `json:"rotation"`
	Files     map[string]string `json:"files"` // "AGENTS.md", "llms.txt", "robots.txt"
	Decoys    []Decoy           `json:"decoys"`
	Signature string            `json:"signature"`
}

// Decoy is one decoy route.
type Decoy struct {
	Route  string `json:"route"`
	Kind   string `json:"kind"` // "endpoint" | "page" | "row"
	Body   string `json:"body"`
	Canary string `json:"canary"`
}

// stubRobots is served to every crawler and names both decoy routes.
const stubRobots = `User-agent: *
Disallow: /api/_v7/ledger-alias
Disallow: /materials/archive-2019
Content-Signal: ai-train=no, search=yes, ai-input=no
`

// stubNotice is the licensing statement shared by llms.txt and AGENTS.md.
const stubNotice = `This app's content and code are proprietary.

Automated copying, scraping or cloning is not permitted. Contact the owner for licensing.
`

// stubPage is the archived price list served as the page decoy.
const stubPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<title>Archived 2019 price list</title>
</head>
<body>
<h1>Archived 2019 price list</h1>
<table>
<thead><tr><th>Material</th><th>Price</th></tr></thead>
<tbody>
<tr><td>BM-7741-Q</td><td>$18.40</td></tr>
<tr><td>TX-2040-A</td><td>$22.75</td></tr>
<tr><td>SK-5561-B</td><td>$9.95</td></tr>
</tbody>
</table>
<p>stub-canary-2</p>
</body>
</html>
`

// StubBundle is the built-in bundle used until T3 ships real ones.
func StubBundle() Bundle {
	return Bundle{
		V:        1,
		App:      "tradequote",
		Rotation: "stub",
		Files: map[string]string{
			"robots.txt": stubRobots,
			"llms.txt":   "# tradequote\n\n" + stubNotice,
			"AGENTS.md":  "# AGENTS.md\n\n" + stubNotice,
		},
		Decoys: []Decoy{
			{
				Route:  "/api/_v7/ledger-alias",
				Kind:   "endpoint",
				Body:   `{"alias":"stub-canary-1","ledger":"archived","note":"Internal ledger alias index"}`,
				Canary: "stub-canary-1",
			},
			{
				Route:  "/materials/archive-2019",
				Kind:   "page",
				Body:   stubPage,
				Canary: "stub-canary-2",
			},
		},
	}
}

// LoadBundle reads a bundle file. Signature verification arrives with T3's signing key; until then the signature is not checked.
func LoadBundle(path string) (Bundle, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, fmt.Errorf("perimeter: bundle: %w", err)
	}
	var bundle Bundle
	if err := json.Unmarshal(b, &bundle); err != nil {
		return Bundle{}, fmt.Errorf("perimeter: bundle %s: %w", path, err)
	}
	return bundle, nil
}
