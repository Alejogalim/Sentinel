// Package adversary runs a bounded, evidence-first attack simulation against an
// app the operator is allowed to test: loopback or a private network by default,
// and a public target only behind both an explicit consent flag and
// SENTINEL_VANTAGE_ALLOW_REMOTE=1.
//
// The simulation is a small swarm of deterministic agents (recon, surface,
// probe, static, judge). An agent is a stage with a name and a transcript, not a
// free-running model: every check a stage runs is a fixed probe whose result is
// recorded. A model, when one is configured, only writes the remediation
// narrative — it never decides whether a finding exists.
package adversary

import (
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// Severity is how much one finding matters to the person running the app.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// Category groups findings by the layer that failed.
type Category string

const (
	CatHeaders    Category = "headers"
	CatCookies    Category = "cookies"
	CatTLS        Category = "tls"
	CatCORS       Category = "cors"
	CatInjection  Category = "injection"
	CatRedirect   Category = "redirect"
	CatTraversal  Category = "traversal"
	CatExposure   Category = "exposure"
	CatDisclosure Category = "disclosure"
	CatMethods    Category = "methods"
	CatRateLimit  Category = "rate_limit"

	// Deep-mode classes: the checks that need an active probe, not a header.
	CatAuthz   Category = "authz"
	CatCSRF    Category = "csrf"
	CatSSRF    Category = "ssrf"
	CatJWT     Category = "jwt"
	CatHost    Category = "host_header"
	CatGraphQL Category = "graphql"

	// Intrusive-mode classes: the checks that create and delete a test record.
	CatMassAssign Category = "mass_assignment"
	CatStoredXSS  Category = "stored_xss"
	CatLogin      Category = "login"

	// The static half, bridged from Dragnet: what the client bundle leaks.
	CatSecret    Category = "client_secret"
	CatLogic     Category = "logic_in_client"
	CatSourcemap Category = "sourcemap"
	CatEndpoints Category = "endpoint_map"
	CatPrompt    Category = "prompt_leak"
	CatDebug     Category = "debug_artifact"
)

// CategoryDepth is the shallowest mode that can observe a category when no
// stage recorded one: 0 standard, 1 deep, 2 intrusive. A run can only retire a
// finding it was capable of seeing, so this is what keeps a standard scan from
// calling a deep finding "fixed".
//
// Category is a coarse proxy: the boolean-SQL probe is deep but reports itself
// as CatInjection, which a standard run can also produce. Every finding
// therefore carries the depth of the stage that produced it (see sim.depth), and
// this mapping is the fallback for a finding built outside a stage.
func CategoryDepth(c Category) int {
	switch c {
	case CatAuthz, CatCSRF, CatSSRF, CatJWT, CatHost, CatGraphQL:
		return 1
	case CatMassAssign, CatStoredXSS, CatLogin:
		return 2
	default:
		return 0
	}
}

// ModeDepth is how deep a mode looks, named the way Options names it.
func ModeDepth(mode string) int {
	switch mode {
	case "intrusive":
		return 2
	case "deep":
		return 1
	default:
		return 0
	}
}

// Location says where a finding was seen. URL and File are mutually exclusive;
// Param names the input the probe exercised, when there is one.
type Location struct {
	URL   string `json:"url,omitempty"`
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
	Param string `json:"param,omitempty"`
}

// Finding is one proven or strongly indicated weakness. Confidence is
// "confirmed" when a probe produced the evidence in the same run, and "likely"
// when the signal is an absence (a missing header, no rate limit observed).
type Finding struct {
	ID         string   `json:"id"`
	Severity   Severity `json:"severity"`
	Category   Category `json:"category"`
	Title      string   `json:"title"`
	Evidence   string   `json:"evidence"`
	Impact     string   `json:"impact"`
	Fix        string   `json:"fix"`
	Location   Location `json:"location"`
	Confidence string   `json:"confidence"`
	CWE        string   `json:"cwe,omitempty"`
	Autofix    bool     `json:"autofix"`
	// OriginID is Dragnet's finding id for bridged static findings, so the
	// patch Dragnet suggests can be traced back to this row.
	OriginID string `json:"originId,omitempty"`
	// Fingerprint identifies this weakness across runs: the same category,
	// title and surface hash to the same string every time. Assigned by
	// AssignFingerprints; see fingerprint.go for what it normalizes away.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Status is this finding's life across runs, filled from the store after
	// reconciliation: "new", "open", "fixed" or "reopened". A report read
	// straight from one run leaves it empty.
	Status string `json:"status,omitempty"`
	// Inferred marks a finding that rests on an inference across two exchanges
	// rather than on what one response plainly showed. "This response carried no
	// Content-Security-Policy" is an observation: reading it once is the whole
	// proof, and re-reading it can only make the report doubt itself. "Adding a
	// quote changed the SQL answer" is an inference, and the Verifier has to
	// reproduce it. Only a check that records a differential sets this.
	Inferred bool `json:"inferred,omitempty"`
	// Seq is this finding's position in the run's emission order. It exists so
	// evidence recorded before dedupe can find its finding again afterwards: a
	// pointer into the findings slice goes stale the moment that slice grows and
	// Go reallocates it, which is how proofs silently detached from their rows.
	Seq int `json:"-"`
	// Proof is the differential the check recorded and the Verifier's answer to
	// it. It travels with the finding because a reader who has to open another
	// document to see the two exchanges has been given a verdict, not evidence.
	Proof *Evidence `json:"proof,omitempty"`
	// Depth is the shallowest run mode that can observe this finding, recorded
	// by the stage that produced it: 0 standard, 1 deep, 2 intrusive. It is set
	// at emit time because a category can be reached by more than one mode.
	Depth int `json:"depth,omitempty"`
}

// Step is one agent's contribution to the run, streamed to the screen and kept
// in the report so a completed run still reads as a transcript.
type Step struct {
	// Agent is the operator handle: what the queue, the ledger and the wire use.
	Agent string `json:"agent"`
	// Name is the operator's name, and Role is the one job it does, so the
	// transcript reads like a team and the UI has a strip to colour.
	Name     string    `json:"name,omitempty"`
	Role     string    `json:"role,omitempty"`
	Title    string    `json:"title"`
	Detail   string    `json:"detail"`
	At       time.Time `json:"at"`
	Findings int       `json:"findings"`
}

// Report is the result of one simulation.
type Report struct {
	Target   string        `json:"target"`
	Kind     string        `json:"kind"` // "url" | "folder"
	Started  time.Time     `json:"started"`
	Finished time.Time     `json:"finished"`
	Duration time.Duration `json:"duration"`
	Requests int           `json:"requests"`
	Steps    []Step        `json:"steps"`
	Findings []Finding     `json:"findings"`
	// Mode is "standard" or "deep": how hard the run attacked.
	Mode string `json:"mode"`
	// Session names the header a credential was sent in ("Cookie",
	// "Authorization"), or is empty when the run was anonymous. The value is
	// never in the report.
	Session string `json:"session,omitempty"`
	// SessionRejected is true when the app answered 401/403 to the supplied
	// credential, so the report tells the operator it tested the logged-out app.
	SessionRejected bool `json:"sessionRejected,omitempty"`
	// Score is 100 for a run that proved nothing, lower as findings accumulate.
	Score int `json:"score"`
	// Summary is the judge agent's prioritized plan. Rules-only runs get a
	// deterministic summary, so this is never empty.
	Summary string   `json:"summary"`
	Model   string   `json:"model,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	// Leads is every hypothesis the run filed, with its owner, its terminal
	// state and the reason it closed. A report that says only "we tested
	// authorization" hides that half the queue ran out of budget; this says
	// which half.
	Leads []LeadRow `json:"leads,omitempty"`
	// Coverage is what the run reached, exercised and skipped, so a clean report
	// can be told apart from a run that never got inside.
	Coverage []CoverageRow `json:"coverage,omitempty"`
	// Ledger is what each operator spent, against the reserve the Verifier kept.
	Ledger []LedgerRow `json:"ledger,omitempty"`
	// Routes is the inventory the source declared, when the target was a folder.
	// It is JSON text rather than a struct because it is a list the screen shows
	// and the fix plan cites, not something the engine reasons about afterwards.
	Routes string `json:"routes,omitempty"`
	// RouteCount is how many routes that inventory holds, for a one-line summary.
	RouteCount int `json:"routeCount,omitempty"`
	// Plan is the ordered remediation plan as JSON: what a coding agent executes.
	// The prose Summary is for the person; this is for the tool.
	Plan string `json:"plan,omitempty"`
	// Team is one row per operator with the work it did, for the team strip.
	Team []Telemetry `json:"team,omitempty"`
	// Roster is who each operator is: the name and the one job it does.
	Roster []TeamMember `json:"roster,omitempty"`
}

// LeadRow is one lead as the report and the screen read it.
type LeadRow struct {
	ID       int64  `json:"id"`
	Operator string `json:"operator"`
	Class    string `json:"class"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
}

// CoverageRow is one line of the coverage ledger.
type CoverageRow struct {
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// LedgerRow is one operator's spend.
type LedgerRow struct {
	Operator string  `json:"operator"`
	Spent    int     `json:"spent"`
	Cap      int     `json:"cap"`
	Share    float64 `json:"share"`
}

// LeadRowOf turns a dispatched lead into its report row.
func LeadRowOf(l QueuedLead, status, reason string) LeadRow {
	return LeadRow{ID: l.ID, Operator: l.Operator, Class: l.Class, Title: l.Title, Status: status, Reason: reason}
}

// Auth is the credential a run sends, when the app behind a login has to be
// tested. It is a value the operator supplied for their own app; the engine
// sends it and never writes it into a report, a step or a note.
//
// The zero value sends nothing, which is what every run before this did.
type Auth struct {
	// Header is the request header the value goes in: "Cookie" or
	// "Authorization". Empty means "Cookie".
	Header string
	// Value is the credential itself.
	Value string
}

// Apply sets the header on a request. A blank auth does nothing.
func (a Auth) Apply(req *http.Request) {
	if strings.TrimSpace(a.Value) == "" {
		return
	}
	name := strings.TrimSpace(a.Header)
	if name == "" {
		name = "Cookie"
	}
	req.Header.Set(name, a.Value)
}

// applyIfAbsent sets the header only when the request does not already carry it.
// It is for requests built outside send() — the static scan shares the run's
// client, and a page the operator authenticated should be read authenticated
// too, without overwriting a header that check set on purpose.
func (a Auth) applyIfAbsent(req *http.Request) {
	if strings.TrimSpace(a.Value) == "" {
		return
	}
	name := strings.TrimSpace(a.Header)
	if name == "" {
		name = "Cookie"
	}
	if req.Header.Get(name) != "" {
		return
	}
	req.Header.Set(name, a.Value)
}

// Describe is what a report may say about the credential: which header carried
// it, never its value. A run that sends no credential says nothing at all.
func (a Auth) Describe() string {
	if strings.TrimSpace(a.Value) == "" {
		return ""
	}
	name := strings.TrimSpace(a.Header)
	if name == "" {
		name = "Cookie"
	}
	return name
}

// Target is what a run points at.
type Target struct {
	Kind string // "url" | "folder"
	URL  string
	Root string
}

// Options tunes a run. The zero value is a rules-only run with default bounds.
type Options struct {
	// AllowRemote must be set, together with SENTINEL_VANTAGE_ALLOW_REMOTE=1,
	// before a public address is touched. Both are checked again in CheckScope.
	AllowRemote bool
	// AI, when set, writes the remediation narrative. It never receives raw
	// evidence: the judge is handed ids, titles and locations only.
	AI ai.Client
	// Model names the model for the report; empty means rules-only.
	Model string
	// OnStep, when set, is called once per step as it completes.
	OnStep func(Step)
	// MaxRequests caps HTTP requests. Zero uses DefaultMaxRequests, or
	// DeepMaxRequests when Deep is set.
	MaxRequests int
	// Deep turns on the exploitation checks: forced browsing, IDOR, SSRF
	// callback, blind SQL injection, host-header injection, JWT analysis,
	// GraphQL introspection and form CSRF. Still read-only, but active.
	Deep bool
	// Browser turns on JavaScript discovery: the target is loaded in headless
	// Chromium and the endpoints its own code calls are added to the surface the
	// other agents test. Off by default, because it needs a browser binary and is
	// slower; a failure is a note, never a failed run.
	Browser bool
	// BrowserPath is the browser to use, when Browser is set. Empty asks for the
	// usual candidates on this machine.
	BrowserPath string
	// Auth is sent on every request of this run, so an app behind a login is
	// tested past the login page. The engine records which header carried it and
	// never the value.
	Auth Auth
	// Intrusive turns on the checks that write: mass assignment, stored XSS and
	// a login rate-limit probe. Every record it creates carries a marker and is
	// deleted again; a write is only attempted where a DELETE route exists.
	// Implies Deep.
	Intrusive bool
}

// DefaultMaxRequests bounds a standard run, whatever the target says.
const DefaultMaxRequests = 80

// DeepMaxRequests bounds a deep run: the extra checks cost more requests, and a
// budget is what keeps "harder" from becoming a load test.
const DeepMaxRequests = 220

// IntrusiveMaxRequests bounds a run that writes: two test records, at most five
// login attempts, and the deep pass that found the endpoints.
const IntrusiveMaxRequests = 320

// penalty converts a severity into score points. A run that proves a critical
// weakness cannot read as mostly safe.
func penalty(s Severity) int {
	switch s {
	case Critical:
		return 30
	case High:
		return 18
	case Medium:
		return 8
	case Low:
		return 3
	}
	return 0
}

// score is 100 minus every finding's penalty, floored at 0.
func score(findings []Finding) int {
	n := 100
	for _, f := range findings {
		n -= penalty(f.Severity)
	}
	if n < 0 {
		return 0
	}
	return n
}

// rank orders severities worst-first for the UI and for numbering.
func rank(s Severity) int {
	switch s {
	case Critical:
		return 0
	case High:
		return 1
	case Medium:
		return 2
	default:
		return 3
	}
}

// number sorts findings worst-first (stable within a severity) and assigns the
// V-001 ids the screen and the fix routes use. Sorting first keeps ids stable
// across reruns of the same target.
func number(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if rank(fs[i].Severity) != rank(fs[j].Severity) {
			return rank(fs[i].Severity) < rank(fs[j].Severity)
		}
		if fs[i].Category != fs[j].Category {
			return fs[i].Category < fs[j].Category
		}
		return fs[i].Title < fs[j].Title
	})
	for i := range fs {
		fs[i].ID = "V-" + pad3(i+1)
	}
}

func pad3(n int) string {
	s := itoa(n)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// clean trims and collapses whitespace in evidence taken from a page, so a
// finding stays one readable line in the transcript.
func clean(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}
