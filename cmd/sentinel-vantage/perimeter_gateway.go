package main

// The admin API's JSON shapes, declared here rather than imported: the desktop
// talks to the gateway over the wire, so these are the contract (§1 of the build
// doc), not the gateway's internal types. Unknown fields are ignored, so a newer
// gateway can add one without breaking an older desktop.

// perimeterStatus is GET /status.
type perimeterStatus struct {
	App           string                 `json:"app"`
	Listen        string                 `json:"listen"`
	Upstream      string                 `json:"upstream"`
	PublicURL     string                 `json:"publicUrl"`
	StartedAt     string                 `json:"startedAt"`
	Version       string                 `json:"version"`
	UpstreamUp    bool                   `json:"upstreamUp"`
	LastRequestAt string                 `json:"lastRequestAt"`
	Bundle        perimeterBundleStatus  `json:"bundle"`
	Model         perimeterModelStatus   `json:"model"`
	Routes        []perimeterRouteStatus `json:"routes"`
	Budget        perimeterBudget        `json:"budget"`
	Last15m       perimeterWindowCounts  `json:"last15m"`
}

// perimeterBundleStatus is what /status says Perimeter is actually serving.
type perimeterBundleStatus struct {
	App       string `json:"app"`
	Source    string `json:"source"` // configured | discovered | honest-only
	Rotation  string `json:"rotation"`
	SignedAt  string `json:"signedAt"`
	Signature string `json:"signature"` // the loaded bundle's signature, "" when none
	Decoys    int    `json:"decoys"`
	Verified  bool   `json:"verified"`
}

// perimeterModelStatus is the detector's provenance line.
type perimeterModelStatus struct {
	N      int     `json:"n"`
	AUC    float64 `json:"auc"`
	Source string  `json:"source"`
}

// perimeterRouteStatus is one configured path policy.
type perimeterRouteStatus struct {
	Prefix string `json:"prefix"`
	Mode   string `json:"mode"`
}

// perimeterBudget is the two records limits.
type perimeterBudget struct {
	RecordsPerSession int `json:"recordsPerSession"`
	RecordsPerIPDay   int `json:"recordsPerIPDay"`
}

// perimeterWindowCounts is the last-15-minutes tally /status carries.
type perimeterWindowCounts struct {
	Clients  int `json:"clients"`
	Requests int `json:"requests"`
	Records  int `json:"records"`
	Stopped  int `json:"stopped"`
	Marks    int `json:"marks"`
	Attacks  int `json:"attacks"`
}

// perimeterClientInfo is one client, as /clients and /clients/{id} return it.
// The detail route adds timeline and marks, which only the drawer needs.
type perimeterClientInfo struct {
	ID           string                  `json:"id"`
	IPHash       string                  `json:"ipHash"`
	UA           string                  `json:"ua"`
	UALabel      string                  `json:"uaLabel"`
	State        string                  `json:"state"`
	Level        int                     `json:"level"`
	Why          []string                `json:"why"`
	FirstSeen    string                  `json:"firstSeen"`
	LastSeen     string                  `json:"lastSeen"`
	Requests     int                     `json:"requests"`
	Sessions     int                     `json:"sessions"`
	Records      int                     `json:"records"`
	Budget       int                     `json:"budget"`
	LastPath     string                  `json:"lastPath"`
	TopPaths     []perimeterPathCount    `json:"topPaths"`
	MarksServed  int                     `json:"marksServed"`
	HonestReads  int                     `json:"honestReads"`
	Attacks      int                     `json:"attacks"`
	Policy       string                  `json:"policy"`
	AllowedUntil string                  `json:"allowedUntil"`
	Timeline     []perimeterTimelineItem `json:"timeline"`
	Marks        []perimeterMark         `json:"marks"`
}

// perimeterPathCount is one entry of topPaths.
type perimeterPathCount struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
}

// perimeterTimelineItem is one client timeline row.
type perimeterTimelineItem struct {
	TS     string  `json:"ts"`
	Kind   string  `json:"kind"`
	Path   string  `json:"path"`
	Reason string  `json:"reason"`
	Level  int     `json:"level"`
	Risk   float64 `json:"risk"`
}

// perimeterMark is one marked record a client was served.
type perimeterMark struct {
	TS     string `json:"ts"`
	Canary string `json:"canary"`
	Served string `json:"served"`
	Path   string `json:"path"`
}

// perimeterClients is GET /clients.
type perimeterClients struct {
	Clients []perimeterClientInfo `json:"clients"`
	Window  string                `json:"window"`
}

// perimeterNeed is one "needs you" row: what happened, in words, and the action
// the screen offers.
type perimeterNeed struct {
	Kind     string `json:"kind"`   // not_connected | gateway_down | upstream_down | bypass | stale_bundle | honest_only | tooling
	Text     string `json:"text"`   // one sentence
	Action   string `json:"action"` // connect | retry | allow | selftest | resign | check
	ClientID string `json:"clientId,omitempty"`
	Label    string `json:"label,omitempty"`
}

// perimeterTargetView is a target as every route but the package route shows it.
// It never carries the token: the token lives in SQLite and on the gateway.
type perimeterTargetView struct {
	ID         int64  `json:"id"`
	AppID      int64  `json:"appId"`
	Kind       string `json:"kind"`
	AdminURL   string `json:"adminUrl"`
	PublicURL  string `json:"publicUrl"`
	CertSHA256 string `json:"certSha256"`
	LastOKAt   string `json:"lastOkAt,omitempty"`
	LastError  string `json:"lastError,omitempty"`
	Connected  bool   `json:"connected"`
}

// perimeterMarksAnswer is GET /marks.
type perimeterMarksAnswer struct {
	Marks []perimeterMarkRow `json:"marks"`
}

// perimeterMarkRow is one ledger mark, flattened for the screen.
type perimeterMarkRow struct {
	TS       string `json:"ts"`
	ClientID string `json:"clientId,omitempty"`
	Session  string `json:"session"`
	Canary   string `json:"canary,omitempty"`
	Served   string `json:"served,omitempty"`
	Path     string `json:"path,omitempty"`
}
