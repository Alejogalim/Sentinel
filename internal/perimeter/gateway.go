package perimeter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/events"
)

const (
	// sessionTTL is how long a session survives without a request.
	sessionTTL = 10 * time.Minute
	// maxTarpits is how many tarpits may run at once, across all sessions.
	maxTarpits = 50
	// maxTarpitsPerSession caps concurrent tarpits held by one session.
	maxTarpitsPerSession = 2
	// maxHistory is how many risk values a session keeps.
	maxHistory = 60
	// maxSessions is how many sessions the admin API reports.
	maxSessions = 100
	// maxLiveSessions is how many sessions may exist at once; the oldest is evicted first.
	maxLiveSessions = 10000
	// maxUA is how many bytes of a User-Agent a session keeps.
	maxUA = 200
	// maxAIReasons is how many AI reason calls may run at once.
	maxAIReasons = 4
	// cookielessKeep is the rolling span of the per-IP cookie-less request counters.
	cookielessKeep = 10 * time.Minute
	// recordKeep is the rolling span of the per-IP distinct-record set.
	recordKeep = 24 * time.Hour
	// maxIPWindows bounds the per-IP tracking table.
	maxIPWindows = 8192
	// maxClients bounds the grouped client table; idle rows are pruned first.
	maxClients = 20000
	// maxRecordsPerIP bounds one address's record set; the oldest hashes are evicted.
	maxRecordsPerIP = 20000
	// maxRecordsPerSession bounds one session's record set.
	maxRecordsPerSession = 20000
	// maxInspectBody is the largest JSON body whose records are counted; bigger ones are
	// streamed through untouched.
	maxInspectBody = 2 << 20
	// defaultTarpitDelay is how long a level-3 page/API request is held before its 429.
	defaultTarpitDelay = 30 * time.Second
	// deescalateAfter is how long risk must stay below the L1 threshold before one level drops.
	deescalateAfter = 2 * time.Minute
	// minPagesForModel is how many page requests a session needs before the model alone may pass L1.
	minPagesForModel = 5
	// minRaiseStreak is how many consecutive scored requests at threshold a model-driven raise takes.
	minRaiseStreak = 2
	// beaconScriptPath serves the JS beacon; beaconPath collects it.
	beaconScriptPath = "/__snt/b.js"
	beaconPath       = "/__snt/b"
)

// Signal names recorded per session and exposed by the admin API.
const (
	signalBudget          = "budget"
	signalIPBudget        = "ip_budget"
	signalCookielessFlood = "cookieless_flood"
	signalAutomation      = "automation"
	signalWebdriver       = "webdriver"
	signalNoJS            = "no_js"
	signalDecoy           = "decoy"
	signalShieldPrefix    = "shield:"
	signalVouchQuota      = "vouch_quota"
	signalCoverage        = "coverage"
)

// vouchWindow is how long one verified token session's export count lasts.
const vouchWindow = 15 * time.Minute

// vouchUse is a verified token session's export count since first.
type vouchUse struct {
	n     int
	first time.Time
}

// beaconJS is the script injected into every proxied HTML response. It reports four cheap
// automation facts a plain header cannot carry:
//
//   - webdriver: navigator.webdriver === true (the standard automation flag; also emitted
//     as the separate "webdriver" signal for the UI).
//   - headlessUA: /HeadlessChrome/i tests navigator.userAgent, which stock headless Chrome
//     and most drivers leave in place.
//   - outerZero: window.outerWidth === 0 && window.outerHeight === 0, the geometry of a
//     windowless (headless-shell) renderer. A headful Chrome always reports non-zero.
//   - cdp: the Runtime.enable console side effect. console.debug on an Error whose .stack
//     is a getter fires only when a CDP client subscribed to console events builds the
//     preview; on an ordinary tab nothing runs. This is NOT a guarantee: Chromium ≥ M137
//     skips user getters during preview, and patched drivers never send Runtime.enable, so
//     a headful CDP agent can answer false here. It is one cheap low-false-positive input,
//     not a headful-CDP detector.
//
// The answer also carries a nonce that Perimeter served with the script, minted for the
// requesting cookie's session at serve time (the script is no-store, so a cached HTML page
// still yields a fresh one). Perimeter checks that nonce against the session: a clean answer
// without a fresh nonce proves nothing. Any true reports signal "automation" and
// headless_hints = 1. A beacon does not score by itself: the next proxied request reads the
// flag.
const beaconNonceMark = "__SNT_NONCE__"

const beaconJS = `(function(){
var r={webdriver:navigator.webdriver===true,headlessUA:/HeadlessChrome/i.test(navigator.userAgent),outerZero:window.outerWidth===0&&window.outerHeight===0,cdp:false,n:'` + beaconNonceMark + `'};
try{
var e=new Error();
Object.defineProperty(e,'stack',{get:function(){r.cdp=true;return ''}});
console.debug(e);
}catch(x){}
try{fetch('/__snt/b',{method:'POST',keepalive:true,headers:{'Content-Type':'application/json'},body:JSON.stringify(r)})}catch(e){}
})();` + "\n"

// infoKey is the context key carrying one proxied request's facts to ModifyResponse.
type infoKey struct{}

// reqInfo is what the response path needs about the request that caused it.
type reqInfo struct {
	level      int    // the session's level when the request was scored
	id         string // session ID
	client     string // grouped client id (ip hash + UA)
	ip         string // client address
	ipHash     string // keyed hash of ip; what the ledger keeps
	ua         string // the User-Agent as sent (empty means none)
	path       string // normalized request path
	asset      bool   // static asset by extension
	cookieless bool   // the request carried no valid session cookie
	verified   bool   // the request carried a valid verified-client token
	allowed    bool   // the operator cleared this client: no budget or level applies
	api        bool   // the request matched an api-policy route
	selftest   bool   // the request carried a valid self-test nonce
}

// session is one tracked client session.
type session struct {
	ID        string             `json:"id"`
	FirstSeen time.Time          `json:"first_seen"`
	LastSeen  time.Time          `json:"last_seen"`
	Requests  int                `json:"requests"`
	Risk      float64            `json:"risk"`
	Level     int                `json:"level"`
	Reason    string             `json:"reason"`
	LatencyMS *float64           `json:"latency_ms"` // null until level ≥1
	UA        string             `json:"ua"`
	History   []float64          `json:"history"`
	Features  map[string]float64 `json:"features"`
	Signals   []string           `json:"signals"`

	Records int `json:"records"` // distinct data records received; copied out by the admin API

	win      Window
	detected bool

	// client is the grouped identity this session belongs to (ip hash + UA);
	// policy is the route policy its latest request matched. selftest marks a
	// request that carried a valid self-test nonce: it is scored normally, so
	// the test proves the ladder, but it never becomes reputation, never alerts
	// and never persists as a copier. stopTold publishes the budget crossing once.
	client   string
	policy   string
	selftest bool
	stopTold bool
	// flagged records that this session already counted as a flagged session on
	// its client row, so a drop and a second crossing is still one session.
	flagged bool

	// recordsBase is the record count a restart restored; the live set is added
	// to it, so a copier that resumes after a deploy is not handed a fresh budget.
	recordsBase int

	// state throttles the durable copy of the gateway's own state, like
	// persistedAt throttles attribution.
	stateAt      time.Time
	stateRecords int
	stateLevel   int
	stateHard    bool

	pages      int                 // page/API requests over the session's lifetime
	records    map[uint64]struct{} // distinct data records received (canonical JSON hashes)
	html       bool                // an HTML page was proxied to this session
	beacon     bool                // the JS beacon was answered
	webdriver  bool                // the beacon reported navigator.webdriver
	automation bool                // the beacon reported a headless/automation fact
	robots     bool                // robots.txt was fetched (honest file)
	ip         string              // the address that made the newest request
	riskRun    int                 // consecutive scored requests at or above the L1 threshold
	lowSince   time.Time           // start of the current below-L1 stretch (zero = high risk)
	hard       bool                // a hard signal holds this session's level up
	tarpits    int                 // concurrent tarpits held
	canaries   map[string]bool     // decoy-row canaries this session was served

	// persistedAt and persistedLevel throttle the durable copy: a busy session
	// writes at most every attributionEvery seconds, and immediately when its
	// level moves.
	persistedAt    time.Time
	persistedLevel int
}

// addSignal records a signal name once.
func (s *session) addSignal(name string) {
	for _, have := range s.Signals {
		if have == name {
			return
		}
	}
	s.Signals = append(s.Signals, name)
}

// hasSignal reports whether name was recorded.
func (s *session) hasSignal(name string) bool {
	for _, have := range s.Signals {
		if have == name {
			return true
		}
	}
	return false
}

// observation is one request's scored outcome.
type observation struct {
	risk      float64
	level     int
	feats     Features
	reason    string
	increased bool
	firstSeen time.Time

	// stopped is the first request that took this session past a records budget;
	// the caller publishes it once, outside the lock.
	stopped    bool
	stopReason string

	// attribution is the durable snapshot this request should record, when one
	// is due. The gateway cannot write it itself: observe holds g.mu, and a
	// disk write under that lock would serialize every request behind a fsync.
	attribution     SessionRecord
	haveAttribution bool
}

// requestFacts is what one proxied request adds to its session's scoring.
type requestFacts struct {
	ip         string
	ipHash     string
	client     string
	req        Request
	headless   float64 // header automation hints
	ua         string
	cookieless int  // cookie-less page/API requests from this address in the last 10 minutes
	ipPinned   bool // this address is over its rolling 24-hour record budget
	allowed    bool // the operator cleared this client: no budget or level applies
	api        bool // the request matched an api-policy route
	selftest   bool // the request carried a valid self-test nonce
}

// ipWindow is one address's recent history: the cookie-less request times of the last ten
// minutes, its distinct data records over the rolling day, and when it was last seen.
type ipWindow struct {
	times     []time.Time // every cookie-less page/API request
	dataTimes []time.Time // the subset that got JSON (a data response)
	// cookielessStop records that this window's cookie-less data cap has already
	// stopped a client, so repeated refusals do not flood the feed or the webhook.
	cookielessStop bool
	records        map[uint64]time.Time // record hash → when this address first received it
	pinUntil       time.Time            // data responses are withheld from this address until then
	pinTold        bool                 // the current pin's ladder event has been published
	pinStopped     bool                 // the current pin's stopped event has been published
	lastPrune      time.Time            // when records were last aged out
	last           time.Time            // newest request, for pruning

	// recordsBase and recordsSince are the count a restart restored and when that
	// window began; the live record set adds to the base until it ages out.
	recordsBase  int
	recordsSince time.Time
	stateAt      time.Time
	stateRecords int
	statePin     time.Time
}

// Gateway is the Perimeter reverse proxy with agent detection and the response ladder.
type Gateway struct {
	cfgMu   sync.RWMutex
	cfg     Config
	cfgPath string // where PUT /config saves, when the gateway was started with -config

	// started is when this process began serving; /status reports it.
	started time.Time

	model *Model
	keyer *Keyer
	bus   *events.Bus
	// bundle is the content this gateway serves. It is guarded by bundleMu
	// rather than g.mu because a reload must not wait on a session sweep, and
	// every reader takes a snapshot.
	bundleMu sync.RWMutex
	bundle   Bundle
	rec      *Recorder
	ledger   *markLedger // tripwire watermark ledger; nil when no ledger is configured
	shield   *Shield
	vouch    *vouchGate // nil when the verified-client tier is off

	target *url.URL
	proxy  *httputil.ReverseProxy

	trusted []*net.IPNet // trusted_proxies: peers whose X-Forwarded-For is believed

	mu           sync.Mutex
	sessions     map[string]*session
	ipWindows    map[string]*ipWindow
	addrRestored map[string]*ipWindow // address hash -> day state loaded on start
	clients      map[string]*clientState
	addrAllow    map[string]time.Time // address hash -> allow expiry
	vouchExports map[string]vouchUse  // verified token session -> exports in its window
	cov          coverage             // distinct records served to heavy readers in the rolling hour
	absorbed     int
	blocked      int
	tarpitHeld   time.Duration // total time tarpitted requests were actually held, across sessions
	lastSweep    time.Time

	// activity is the rolling minute ring /activity and /status read.
	activity activity

	// nonces are the live self-test nonces, valid for selftestNonceTTL.
	nonceMu sync.Mutex
	nonces  map[string]time.Time

	// upstream health, probed by the background monitor Admin starts.
	upstreamMu        sync.Mutex
	upstreamUp        bool
	upstreamDownSince time.Time
	upstreamTold      bool
	upstreamDownAfter time.Duration
	bgOnce            sync.Once

	sem         chan struct{} // global tarpit slots
	tarpitDelay time.Duration

	aiSem chan struct{} // caps concurrent AI reason calls

	sink Sink        // durable attribution, set by the command; nil disables it
	rep  *Reputation // clients already judged; nil means every restart is fresh
}

// NewGateway builds a gateway. rec may be nil (no recording).
func NewGateway(cfg Config, model *Model, keyer *Keyer, bus *events.Bus, bundle Bundle, rec *Recorder) (*Gateway, error) {
	target, err := url.Parse(cfg.Upstream)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("perimeter: bad upstream %q", cfg.Upstream)
	}
	if model == nil {
		model = DefaultModel()
	}
	trusted, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		cfg:               cfg,
		started:           time.Now(),
		model:             model,
		keyer:             keyer,
		bus:               bus,
		bundle:            bundle,
		rec:               rec,
		ledger:            newMarkLedger(cfg.Tripwire.Ledger),
		shield:            NewShield(cfg.Shield),
		target:            target,
		trusted:           trusted,
		sessions:          make(map[string]*session),
		ipWindows:         make(map[string]*ipWindow),
		addrRestored:      make(map[string]*ipWindow),
		clients:           make(map[string]*clientState),
		addrAllow:         make(map[string]time.Time),
		vouchExports:      make(map[string]vouchUse),
		nonces:            make(map[string]time.Time),
		upstreamUp:        true,
		upstreamDownAfter: upstreamDownAfter,
		cov:               coverage{seen: make(map[uint64]time.Time)},
		sem:               make(chan struct{}, maxTarpits),
		tarpitDelay:       defaultTarpitDelay,
		aiSem:             make(chan struct{}, maxAIReasons),
	}
	if cfg.VouchPub != "" {
		g.vouch = newVouchGate(cfg.VouchPub, VouchPath)
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)                    // routes to the upstream and drops the inbound Host
			pr.Out.Header.Del("Accept-Encoding") // identity encoding, so ModifyResponse can edit HTML
			// Range turns a data response into a 206, which ModifyResponse never inspects:
			// drop it (and If-Range) for everything that is not a static asset, so a page
			// fetched with "Range: bytes=0-" is still counted and withheld like any other.
			if !isAssetPath(normalizePath(pr.In.URL.Path)) {
				pr.Out.Header.Del("Range")
				pr.Out.Header.Del("If-Range")
			}
			// The upstream sees the address Perimeter actually keys on, not a forged
			// X-Forwarded-For from the client.
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-For", g.clientIP(pr.In))
		},
		ModifyResponse: g.modify,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream unavailable"})
		},
	}
	return g, nil
}

// ServeHTTP proxies one request, inspecting, scoring and applying the response ladder.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	cfg := g.config()

	// A self-test request is processed exactly like any other — that is what makes
	// the test prove the ladder — but its responses carry the answer header, and
	// its session never becomes reputation, never alerts and never persists as a
	// copier.
	selftest := g.selftestRequest(r)
	if selftest {
		w.Header().Set(selftestOKHeader, "1")
	}

	id, set := g.keyer.Key(r)
	if set != nil {
		http.SetCookie(w, set)
	}
	cookieless := set != nil

	ip := g.clientIP(r)
	ipHash := g.hashIP(ip)
	ua := r.UserAgent()
	client := clientID(ipHash, ua)
	allowed := g.allowed(client, ipHash, now)

	if !selftest {
		g.activity.request(now)
	}
	defer func() {
		if !selftest {
			g.saveStateFor(id, time.Now())
		}
	}()

	// Vouch: one endpoint needs a verified-client token. The gate answers before
	// scoring and before the upstream, so a refused request touches neither.
	// A verified client on the gated endpoint is a known customer rather than a
	// suspected copier, so the budgets below must not refuse it the export the
	// tier just granted (by design far past the per-address record budget).
	// Everywhere else the token buys nothing: browsing is budgeted like anyone's.
	if g.vouch != nil && g.vouch.guards(r.URL.Path) && !g.vouch.allow(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": vouchDenied})
		return
	}
	verified := g.vouch != nil && g.vouch.guards(r.URL.Path) && g.vouch.verified(r)
	if verified && r.Method == http.MethodGet && g.vouchExhausted(w, r, id, client, time.Now()) {
		return
	}

	norm := normalizePath(r.URL.Path)
	asset := isAssetPath(norm)
	policy := g.routePolicy(norm)
	api := policy == RouteAPI

	// Honest files reach everyone at every level, unscored. The two an agent reads
	// for permission carry a per-session reference: a normal, visible line that
	// says "quote this when you write to us". It is honest — it is a real support
	// reference — and it is attributable, because the mark behind it is the same
	// one the ledger records for this session.
	if r.Method == http.MethodGet {
		name := strings.TrimPrefix(r.URL.Path, "/")
		bundle := g.servedBundle()
		if key, body, ok := honestFile(bundle, name); ok {
			robots := strings.EqualFold(key, "robots.txt")
			g.mark(id, func(s *session) {
				if robots {
					s.robots = true
				}
				g.attributeSessionLocked(s, client, ua, policy, selftest)
			})
			if !selftest {
				g.mu.Lock()
				g.touchClientLocked(client, ipHash, ua, norm, api, false, now)
				g.mu.Unlock()
			}
			if strings.EqualFold(key, "AGENTS.md") || strings.EqualFold(key, "llms.txt") {
				body = g.referenceHonestFile(id, key, body, ua, ipHash, client)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, body)
			return
		}
	}

	// The beacon script and its collector belong to Perimeter: never proxied, never scored.
	switch r.URL.Path {
	case beaconScriptPath:
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				// The nonce is minted here, for the session the request's cookie names,
				// not baked into the HTML: a cached page still gets a fresh one.
				_, _ = io.WriteString(w, strings.Replace(beaconJS, beaconNonceMark, g.keyer.Nonce(id, time.Now()), 1))
			}
		}
		return
	case beaconPath:
		if r.Method == http.MethodPost {
			g.recordBeacon(id, r)
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}

	// Attack signatures and abuse limits come before scoring: a blocked request is never proxied.
	if v := g.shield.Inspect(r, id, ip, now); v.Block {
		// Only a confident attack, or repeated blocks, pins the session at level 3. A single
		// low-confidence rule still refuses this request, but must not lock a human out.
		level := 3
		if v.Pin {
			g.blockSession(id, v, now)
		} else {
			level = g.noteBlock(id, v, now)
		}
		g.blockedAdd(1)
		reason := v.Rule + ": " + v.Detail
		if !selftest {
			g.activity.attacks(now)
		}
		g.mu.Lock()
		if s := g.sessions[id]; s != nil {
			g.attributeSessionLocked(s, client, ua, policyName(api), selftest)
		}
		g.touchClientLocked(client, ipHash, ua, norm, api, selftest, now)
		if s := g.sessions[id]; s != nil {
			g.noteSessionFlaggedLocked(s)
		}
		g.clientAttackLocked(client, norm, now)
		g.mu.Unlock()
		g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindAttack, Path: r.URL.Path, Risk: 1, Level: level, Reason: reason})
		if v.Pin {
			g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindLadder, Path: r.URL.Path, Risk: 1, Level: 3, Reason: reason})
		}
		g.writeBlocked(w, v)
		return
	}

	// A client that never returns its cookie is a fresh session every request; once an IP
	// floods that way, every new session it opens starts up the ladder.
	flood := 0
	if cookieless && !asset && !verified {
		flood = g.noteCookieless(ip, now)
	}

	// The cookie-less data cap is decided on what the upstream actually returned (see modify),
	// so a client claiming a document on a JSON fetch is counted like any other. A claimed
	// data request past the cap is refused here; a claimed document is proxied and refused at
	// response time if the upstream answers with anything but HTML. An allowed client skips
	// every budget, this one included.
	if cookieless && !asset && !verified && !allowed && !isDocumentNavigation(r) && !isHealthPath(norm) && cfg.Budget.CookielessDataPer10m > 0 {
		if n := g.cookielessDataCount(ip, now); n >= cfg.Budget.CookielessDataPer10m {
			g.blockedAdd(1)
			reason := fmt.Sprintf("%s: %d cookie-less data responses to this address in 10m", signalCookielessFlood, n)
			g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindLadder, Path: r.URL.Path, Risk: 1, Level: 3, Reason: reason})
			g.announceCookielessStop(id, client, ip, r.URL.Path, reason, selftest, now)
			w.Header().Set("Retry-After", "600")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
	}

	// The per-address record budget is fed from response bodies, not request paths:
	// rotating cookies does not reset how much of the catalog the address has received.
	facts := requestFacts{
		ip:       ip,
		ipHash:   ipHash,
		client:   client,
		allowed:  allowed,
		api:      api,
		selftest: selftest,
		req: Request{
			T:        now,
			Path:     norm,
			RawQuery: r.URL.RawQuery,
			Asset:    asset,
			Decoy:    g.isDecoy(norm),
		},
		headless:   HeadlessHints(r.Header),
		ua:         ua,
		cookieless: flood,
	}
	if limit := cfg.Budget.RecordsPerIPDay; limit > 0 && !verified && !allowed && g.ipPinned(ip, now) {
		facts.ipPinned = true
		// One ladder event per pin, not one per refused request: the feed would drown.
		if g.announcePin(ip) {
			g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindLadder, Path: r.URL.Path, Risk: 1, Level: 3,
				Reason: fmt.Sprintf("ip_budget: %d distinct records to this address in 24h", g.ipRecordCount(ip, now))})
		}
		if g.announcePinStop(ip) {
			g.announceStopped(id, client, r.URL.Path, fmt.Sprintf("ip_budget: %d distinct records to this address in 24h", g.ipRecordCount(ip, now)), 3)
		}
	}
	obs := g.observe(id, facts, cfg)
	if obs.haveAttribution {
		g.saveSession(obs.attribution)
	}

	if g.rec != nil {
		g.rec.record(id+"@"+strconv.FormatInt(obs.firstSeen.Unix(), 10), obs.feats)
	}

	g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindRequest, Path: r.URL.Path, Risk: obs.risk, Level: obs.level})
	if obs.increased {
		g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindLadder, Path: r.URL.Path, Risk: obs.risk, Level: obs.level, Reason: obs.reason})
		if os.Getenv("SENTINEL_AI_KEY") != "" {
			select {
			case g.aiSem <- struct{}{}:
				go func() {
					defer func() { <-g.aiSem }()
					g.aiReason(id, client, obs.risk, obs.level, obs.feats)
				}()
			default: // all slots busy: keep the template reason
			}
		}
	}
	if obs.stopped {
		g.announceStopped(id, client, r.URL.Path, obs.stopReason, obs.level)
	}

	// Decoy content is only ever served to a session at level ≥2, and only when the maze step is on.
	// The body is stamped per session before it is written: a harvested decoy page then
	// names the session that received it instead of only proving that someone copied.
	// An api-policy request is budgets, shield and record counting only: no decoy, no beacon.
	if decoy, ok := g.decoy(norm); ok && obs.level >= 2 && cfg.Ladder.Maze && !api {
		g.absorbedAdd(1)
		g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindDecoyHit, Path: r.URL.Path, Risk: obs.risk, Level: obs.level})
		body := decoy.Body
		if mark := g.sessionMark(id); mark != "" && decoy.Canary != "" {
			body = markDecoyBody(body, decoy.Canary, mark)
			g.noteDecoyServed(&reqInfo{id: id, ip: ip, ipHash: ipHash, ua: ua, path: norm, level: obs.level, client: client}, decoy.Canary, mark, true)
		}
		w.Header().Set("Content-Type", decoyContentType(decoy.Kind))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
		return
	}

	// At level 3 a data request is held, then refused: no upstream bytes ever reach it.
	// Documents, assets, the beacon and health paths still work; a document claim that
	// turns out to be JSON is withheld by modify (the headers are not trusted).
	if obs.level >= 3 && cfg.Ladder.Tarpit && !verified && isDataRequest(r, asset, norm) {
		g.tarpit(w, r, id, client, obs.risk, obs.level)
		return
	}

	ctx := context.WithValue(r.Context(), infoKey{}, &reqInfo{
		level:      obs.level,
		id:         id,
		ip:         ip,
		ipHash:     ipHash,
		ua:         ua,
		path:       norm,
		asset:      asset,
		cookieless: cookieless,
		verified:   verified,
		client:     client,
		allowed:    allowed,
		api:        api,
		selftest:   selftest,
	})
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// observe records one request in its session, scores it and returns the outcome.
func (g *Gateway) observe(id string, facts requestFacts, cfg Config) observation {
	now := facts.req.T
	g.mu.Lock()
	defer g.mu.Unlock()

	g.sweepLocked(now)
	isNew := false
	s := g.sessions[id]
	if s == nil {
		if len(g.sessions) >= maxLiveSessions {
			g.evictOldestLocked()
		}
		s = newSession(id, now)
		g.sessions[id] = s
		isNew = true
		// A client we have judged before does not get a clean slate: the level it
		// left at (decayed by silence, capped by how much we can recognise) is the
		// level it starts at, and the reason says which match earned it. The
		// self-test and an allowed client are exceptions: neither is a copier, and
		// the self-test must prove the live ladder, not a remembered level.
		if !facts.selftest && !facts.allowed {
			if lvl, reason, sigs := g.reputationFloor(id, facts, now); lvl > 0 {
				s.Level = lvl
				s.Reason = reason
				for _, sig := range sigs {
					s.addSignal(sig)
				}
			}
		}
		// A cookie-less client is a fresh session every request, so per-session budgets can
		// never see its volume; the address does. Over budget it starts at level 2, over
		// twice the budget at level 3, where page/API requests are refused outright.
		if limit := cfg.Budget.CookielessPer10m; limit > 0 && !facts.allowed && facts.cookieless > limit {
			s.addSignal(signalCookielessFlood)
			s.hard = true
			s.Level = 2
			s.Reason = "cookie-less request flood from this address"
			if facts.cookieless > 2*limit {
				s.Level = 3
			}
		}
	}
	prev := s.Level

	s.LastSeen = now
	s.Requests++
	g.attributeSessionLocked(s, facts.client, facts.ua, policyName(facts.api), facts.selftest)
	if !facts.req.Asset {
		s.pages++
	}
	s.win.Add(facts.req)

	s.ip = facts.ip
	if facts.ipPinned && !facts.allowed {
		// The address budget is a time-boxed fact, not a sticky one: the level is floored at 3
		// while the 24-hour window holds, then de-escalates like any model-only raise.
		s.addSignal(signalIPBudget)
		s.Reason = "ip_budget: this address exceeded its daily record budget"
	}

	headless := facts.headless
	if s.webdriver || s.automation {
		headless = 1
	}
	// An api-policy route is budgets, shield and record counting only: header
	// automation hints, the no-JS signal and the model's level raise do not apply.
	if facts.api {
		headless = 0
	}
	noJS := !facts.api && s.html && s.pages >= 10 && !s.beacon
	f := s.win.Features(headless, noJS)
	if f[7] > 0 {
		s.addSignal(signalNoJS)
	}
	risk := g.model.Score(f)

	// Hysteresis: a single noisy request never raises a level, and the model alone cannot
	// pass level 1 before the session has behaved like a browser for a few pages.
	if risk >= cfg.Thresholds[0] {
		s.riskRun++
	} else {
		s.riskRun = 0
	}
	// A session that ran our beacon and reported no automation fact is a real browser
	// executing our script: the nonce in its answer proves it fetched our HTML in the last
	// half hour, though the four facts themselves are still client-claimed. Paging ten
	// catalog pages produces the same shape features a copier does (rpm, sequential params,
	// few assets), so the model alone must not flag it — and must let it go the moment it
	// answers: the record budgets are what stop a copier that drives a real browser. A
	// session with no beacon, or one whose beacon named webdriver/headless/CDP, keeps the
	// model. A clean answer buys only this model exemption, never budget headroom.
	proven := s.beacon && !s.automation && !s.webdriver

	candidate := s.Level
	if proven && !s.hard && candidate > 0 {
		candidate = 0 // a browser that just proved itself must not wait out the hysteresis
	}
	modelLevel := Level(risk, cfg.Thresholds)
	if modelLevel > 1 && s.pages < minPagesForModel {
		modelLevel = 1
	}
	if proven || facts.api || facts.allowed {
		modelLevel = 0
	}
	if modelLevel > candidate && s.riskRun >= minRaiseStreak {
		candidate = modelLevel
	}

	// Hard signals bypass hysteresis: they are facts, not probabilities.
	if facts.req.Decoy && !facts.api && !facts.allowed && (s.Level >= 1 || s.robots) {
		s.addSignal(signalDecoy)
		s.hard = true
		s.Reason = "followed a decoy route"
		if candidate < 3 {
			candidate = 3
		}
	}
	// The session budget: distinct data records received, whatever the page, query or
	// method that returned them. Paging a listing a few times is normal; hundreds of rows
	// is a copy.
	stopped := false
	stopReason := ""
	if limit := cfg.Budget.RecordsPerSession; limit > 0 && !facts.allowed && s.recordCount() > limit {
		s.addSignal(signalBudget)
		s.hard = true
		s.Reason = fmt.Sprintf("data budget: %d distinct records received", s.recordCount())
		if s.recordCount() > 2*limit {
			if candidate < 3 {
				candidate = 3
			}
		} else if candidate < 2 {
			candidate = 2
		}
		// The crossing is announced once per session, at the moment it happens: the
		// client hit a records budget, and from here every decision is a refusal,
		// a tarpit or a mark.
		if !s.stopTold {
			s.stopTold = true
			stopped = true
			stopReason = fmt.Sprintf("stopped at its data budget: %d distinct records (limit %d)", s.recordCount(), limit)
		}
	}

	// De-escalation: one level at a time, only for sessions held up by the model alone.
	if !s.hard {
		if risk < cfg.Thresholds[0] {
			if s.lowSince.IsZero() {
				s.lowSince = now
			}
			if now.Sub(s.lowSince) >= deescalateAfter && candidate > 0 {
				candidate--
				s.lowSince = now
			}
		} else {
			s.lowSince = time.Time{}
		}
	}
	// The address budget is a floor, not a sticky signal: while the rolling window holds,
	// every session from that address stays at 3 however quiet its own history is.
	if facts.ipPinned && !facts.allowed {
		candidate = 3
	}
	// An allowed client skips every level as well as every budget.
	if facts.allowed {
		candidate = 0
		s.hard = false
	}
	if candidate > 3 {
		candidate = 3
	}

	increased := candidate > prev
	dropped := candidate < prev
	s.Level = candidate
	s.Risk = risk
	s.Features = featureMap(f)
	s.History = append(s.History, risk)
	if len(s.History) > maxHistory {
		s.History = s.History[len(s.History)-maxHistory:]
	}
	var reason string
	if dropped && candidate == 0 {
		s.Reason = "" // back to unflagged: the old explanation no longer applies
	}
	if increased {
		switch {
		case !s.hard:
			reason = reasonText(f, g.model.Contributions(f))
		case s.Reason == "":
			reason = "flagged by a hard signal"
		default:
			reason = s.Reason
		}
		s.Reason = reason
	}
	if s.Level >= 1 && !s.detected {
		s.detected = true
		ms := float64(now.Sub(s.FirstSeen).Milliseconds())
		s.LatencyMS = &ms
	}
	g.recordClientLocked(s, facts, now, isNew)
	g.noteSessionFlaggedLocked(s)
	out := observation{
		risk: risk, level: candidate, feats: f, reason: reason, increased: increased,
		firstSeen: s.FirstSeen, stopped: stopped, stopReason: stopReason,
	}
	out.attribution, out.haveAttribution = g.attributionLocked(s, now)
	return out
}

// recordCount is how many distinct data records this session received,
// including the base a restart restored.
func (s *session) recordCount() int {
	return s.recordsBase + len(s.records)
}

// recordCount is how many distinct data records this address received in its
// rolling day, including the base a restart restored.
func (w *ipWindow) recordCount() int {
	return w.recordsBase + len(w.records)
}

// newSession returns a session at level 0 with its ladders empty.
func newSession(id string, now time.Time) *session {
	return &session{
		ID:        id,
		FirstSeen: now,
		LastSeen:  now,
		Signals:   []string{},
		records:   make(map[uint64]struct{}),
	}
}

// mark applies f to the session id, creating the session when this is its first request.
func (g *Gateway) mark(id string, f func(*session)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		if len(g.sessions) >= maxLiveSessions {
			g.evictOldestLocked()
		}
		s = newSession(id, time.Now())
		g.sessions[id] = s
	}
	f(s)
}

// recordBeacon records the JS beacon answer on its session; a beacon naming a session
// Perimeter never scored is ignored, so it cannot conjure one. The answer must echo the
// nonce minted for that session (see Keyer.Nonce): without a fresh one the whole beacon is
// ignored and the session stays unproven, so a client that never ran our HTML gains
// nothing by POSTing a clean-looking body. Any automation fact (see beaconJS) sets the
// session's headless flag to 1 and records the "automation" signal; webdriver additionally
// keeps its own signal, as the UI has always shown it.
func (g *Gateway) recordBeacon(id string, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	var in struct {
		Webdriver  bool   `json:"webdriver"`
		HeadlessUA bool   `json:"headlessUA"`
		OuterZero  bool   `json:"outerZero"`
		CDP        bool   `json:"cdp"`
		Nonce      string `json:"n"`
	}
	_ = json.Unmarshal(body, &in)
	if !g.keyer.VerifyNonce(id, in.Nonce, time.Now()) {
		return // missing, forged or stale: no proof
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		return
	}
	s.beacon = true
	if in.Webdriver {
		s.webdriver = true
		s.addSignal(signalWebdriver)
	}
	if in.Webdriver || in.HeadlessUA || in.OuterZero || in.CDP {
		s.automation = true
		s.addSignal(signalAutomation)
	}
}

// blockSession pins a session at level 3 with the shield rule as its signal.
func (g *Gateway) blockSession(id string, v Verdict, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		if len(g.sessions) >= maxLiveSessions {
			g.evictOldestLocked()
		}
		s = newSession(id, now)
		g.sessions[id] = s
	}
	s.LastSeen = now
	s.Requests++
	s.Level = 3
	s.Risk = 1
	s.hard = true
	s.addSignal(signalShieldPrefix + v.Rule)
	s.Reason = v.Rule + ": " + v.Detail
	s.History = append(s.History, 1)
	if len(s.History) > maxHistory {
		s.History = s.History[len(s.History)-maxHistory:]
	}
}

// noteBlock records a shield refusal that does not pin its session. The rule stays visible
// on the session, but its level and hard flag are untouched, so one low-confidence false
// positive cannot hold a human at level 3. It returns the session's level for the event.
func (g *Gateway) noteBlock(id string, v Verdict, now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		if len(g.sessions) >= maxLiveSessions {
			g.evictOldestLocked()
		}
		s = newSession(id, now)
		g.sessions[id] = s
	}
	s.LastSeen = now
	s.Requests++
	s.addSignal(signalShieldPrefix + v.Rule)
	if s.Reason == "" {
		s.Reason = v.Rule + ": " + v.Detail
	}
	return s.Level
}

// writeBlocked answers a blocked request in plain text with the verdict's status.
func (g *Gateway) writeBlocked(w http.ResponseWriter, v Verdict) {
	status := v.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "30")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "request blocked by perimeter\n")
}

// ipWindowPeek returns the address window keyed by hash, whether it is already
// adopted under the raw address or still waiting in the restored table.
func (g *Gateway) ipWindowPeek(key string) *ipWindow {
	if w := g.ipWindows[key]; w != nil {
		return w
	}
	if w := g.addrRestored[key]; w != nil {
		return w
	}
	for addr, w := range g.ipWindows {
		if g.hashIP(addr) == key {
			return w
		}
	}
	return nil
}

// ipWindowLocked returns the tracking window for ip, creating and pruning it when needed.
// The caller holds g.mu.
func (g *Gateway) ipWindowLocked(ip string, now time.Time) *ipWindow {
	w := g.ipWindows[ip]
	if w == nil {
		// A state row loaded on start is keyed by the address hash, because the
		// raw address is not persisted. The first request adopts it.
		if r := g.addrRestored[g.hashIP(ip)]; r != nil {
			w = r
			delete(g.addrRestored, g.hashIP(ip))
		} else {
			w = &ipWindow{records: make(map[uint64]time.Time)}
		}
		if len(g.ipWindows) >= maxIPWindows {
			g.pruneIPWindowsLocked(now)
		}
		g.ipWindows[ip] = w
	}
	return w
}

// noteCookieless records one cookie-less page/API request from ip and returns the number of
// such requests that address made in the rolling ten-minute window, this one included.
func (g *Gateway) noteCookieless(ip string, now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()

	w := g.ipWindowLocked(ip, now)
	cut := now.Add(-cookielessKeep)
	drop := 0
	for drop < len(w.times) && w.times[drop].Before(cut) {
		drop++
	}
	if drop > 0 {
		w.times = append(w.times[:0], w.times[drop:]...)
	}
	w.times = append(w.times, now)
	w.last = now
	return len(w.times)
}

// noteCookielessData records one cookie-less data response to ip (one whose body was not
// HTML) and returns how many that address received in the rolling ten-minute window, this
// one included. The all-request counter (noteCookieless) is separate and unchanged.
func (g *Gateway) noteCookielessData(ip string, now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()

	w := g.ipWindowLocked(ip, now)
	w.last = now
	trimDataTimes(w, now)
	w.dataTimes = append(w.dataTimes, now)
	return len(w.dataTimes)
}

// cookielessDataCount returns how many cookie-less data responses ip received in the
// rolling ten-minute window, pruning the ones that aged out.
func (g *Gateway) cookielessDataCount(ip string, now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()

	w := g.ipWindows[ip]
	if w == nil {
		return 0
	}
	trimDataTimes(w, now)
	return len(w.dataTimes)
}

// trimDataTimes drops the cookie-less data timestamps older than the window.
func trimDataTimes(w *ipWindow, now time.Time) {
	cut := now.Add(-cookielessKeep)
	drop := 0
	for drop < len(w.dataTimes) && w.dataTimes[drop].Before(cut) {
		drop++
	}
	if drop > 0 {
		w.dataTimes = append(w.dataTimes[:0], w.dataTimes[drop:]...)
	}
	if len(w.dataTimes) == 0 {
		w.cookielessStop = false // a fresh window may stop a client again
	}
}

// noteRecords adds the record hashes of one delivered JSON response to the session's set and
// to its address's rolling-day set. Escalation is not decided here: the next request sees
// the larger sets, so the response that crossed a budget is still delivered in full.
func (g *Gateway) noteRecords(id, ip string, hashes []uint64, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if s := g.sessions[id]; s != nil {
		if s.records == nil {
			s.records = make(map[uint64]struct{}, len(hashes))
		}
		for _, h := range hashes {
			if len(s.records) >= maxRecordsPerSession {
				break
			}
			s.records[h] = struct{}{}
		}
		if !s.selftest {
			g.activity.records(now, len(hashes))
		}
	}
	if ip != "" {
		w := g.ipWindowLocked(ip, now)
		w.last = now
		if w.lastPrune.IsZero() || now.Sub(w.lastPrune) >= time.Minute {
			g.pruneIPRecordsLocked(w, now)
		}
		for _, h := range hashes {
			if _, seen := w.records[h]; !seen {
				w.records[h] = now
			}
		}
		if over := len(w.records) - maxRecordsPerIP; over > 0 {
			g.evictOldestRecordsLocked(w, over)
		}
	}
}

// ipRecordCount returns how many distinct records ip received in the rolling day, pruning
// the ones that aged out. It never creates a window.
func (g *Gateway) ipRecordCount(ip string, now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()

	w := g.ipWindows[ip]
	if w == nil {
		return 0
	}
	if w.lastPrune.IsZero() || now.Sub(w.lastPrune) >= time.Minute {
		g.pruneIPRecordsLocked(w, now)
	}
	return w.recordCount()
}

// ipPinned reports whether ip's data responses are withheld by its day budget.
func (g *Gateway) ipPinned(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.ipWindows[ip]
	return w != nil && now.Before(w.pinUntil)
}

// heavyAfter reports whether session id would hold at least the heavy-reader threshold of
// distinct records once hashes are delivered to it: the coverage budget judges a session on
// what it holds after the response, so a fresh session is not light for its first pages.
func (g *Gateway) heavyAfter(id string, hashes []uint64, b Budget) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		return false
	}
	n := s.recordCount()
	fresh := make(map[uint64]struct{}, len(hashes))
	for _, h := range hashes {
		if _, ok := s.records[h]; ok {
			continue
		}
		if _, ok := fresh[h]; ok {
			continue
		}
		fresh[h] = struct{}{}
		n++
	}
	return n >= heavyThreshold(b)
}

// ipWouldExceed reports whether delivering hashes would take ip past limit distinct records
// in the rolling day, counting only hashes the address does not hold yet.
func (g *Gateway) ipWouldExceed(ip string, hashes []uint64, limit int, now time.Time) bool {
	if limit <= 0 || len(hashes) == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	w := g.ipWindows[ip]
	if w == nil {
		// No records yet: only an absurdly large page could exceed the budget on its own.
		return distinct(hashes) > limit
	}
	if w.lastPrune.IsZero() || now.Sub(w.lastPrune) >= time.Minute {
		g.pruneIPRecordsLocked(w, now)
	}
	fresh := 0
	seen := make(map[uint64]struct{}, len(hashes))
	for _, h := range hashes {
		if _, ok := w.records[h]; ok {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		fresh++
	}
	return w.recordCount()+fresh > limit
}

// distinct counts the distinct hashes in h.
func distinct(h []uint64) int {
	if len(h) < 2 {
		return len(h)
	}
	seen := make(map[uint64]struct{}, len(h))
	for _, v := range h {
		seen[v] = struct{}{}
	}
	return len(seen)
}

// pinIPData withholds ip's data responses for the rolling day, from a response that would
// have taken it past its budget.
func (g *Gateway) pinIPData(ip string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.ipWindowLocked(ip, now)
	w.last = now
	if !now.Before(w.pinUntil) {
		w.pinStopped = false // a new pin stops its client once
	}
	w.pinUntil = now.Add(recordKeep)
	w.pinTold = false // a new pin announces itself once
}

// announcePin reports whether ip's current pin has not been announced yet, marking it told.
// A pin publishes its ladder event once, however many requests it refuses.
func (g *Gateway) announcePin(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.ipWindows[ip]
	if w == nil || w.pinTold {
		return false
	}
	w.pinTold = true
	return true
}

// announcePinStop reports whether ip's current pin has not stopped its client
// yet, marking it told. One pin stops a client once, however many requests it
// refuses afterwards.
func (g *Gateway) announcePinStop(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.ipWindows[ip]
	if w == nil || w.pinStopped {
		return false
	}
	w.pinStopped = true
	return true
}

// pruneIPRecordsLocked drops the records ip received more than a rolling day ago.
// The restored base ages out with the same window: it is a count whose records
// all arrived when that window began.
func (g *Gateway) pruneIPRecordsLocked(w *ipWindow, now time.Time) {
	cut := now.Add(-recordKeep)
	for h, at := range w.records {
		if at.Before(cut) {
			delete(w.records, h)
		}
	}
	if !w.recordsSince.IsZero() && w.recordsSince.Before(cut) {
		w.recordsBase = 0
		w.recordsSince = time.Time{}
	}
	w.lastPrune = now
}

// evictOldestRecordsLocked drops the n oldest record hashes, holding the set at its cap.
func (g *Gateway) evictOldestRecordsLocked(w *ipWindow, n int) {
	type rec struct {
		h  uint64
		at time.Time
	}
	all := make([]rec, 0, len(w.records))
	for h, at := range w.records {
		all = append(all, rec{h, at})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	if n > len(all) {
		n = len(all)
	}
	for _, r := range all[:n] {
		delete(w.records, r.h)
	}
}

// pruneIPWindowsLocked drops idle IP windows, then the oldest, until the table is half full.
// A pinned address keeps its window until its pin expires: evicting it would clear the
// refusal it is serving. Eviction is one pass plus a sort, not one full scan per entry.
func (g *Gateway) pruneIPWindowsLocked(now time.Time) {
	cut := now.Add(-recordKeep)
	type entry struct {
		ip   string
		last time.Time
	}
	remaining := make([]entry, 0, len(g.ipWindows))
	for ip, w := range g.ipWindows {
		if now.Before(w.pinUntil) {
			continue // pinned: its record set and pin are still load-bearing
		}
		if w.last.Before(cut) {
			delete(g.ipWindows, ip) // past the day every counter has aged out already
			continue
		}
		remaining = append(remaining, entry{ip, w.last})
	}
	if len(g.ipWindows) <= maxIPWindows/2 {
		return
	}
	sort.Slice(remaining, func(i, j int) bool { return remaining[i].last.Before(remaining[j].last) })
	need := len(g.ipWindows) - maxIPWindows/2
	if need > len(remaining) {
		need = len(remaining)
	}
	for _, e := range remaining[:need] {
		delete(g.ipWindows, e.ip)
	}
}

// isDocumentNavigation reports a top-level document navigation: Sec-Fetch-Dest says
// "document" or the Accept header offers HTML. Anything else — a fetch() from script, an
// XHR, a JSON client that sends neither — is not how a browser asks an origin that already
// set its cookie on the HTML for data.
func isDocumentNavigation(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "document") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

// clientIP returns the address Perimeter keys its per-address budgets on. The direct peer is
// used unless it is one of trusted_proxies; then the address is the rightmost
// X-Forwarded-For hop that is not itself trusted, since each proxy appends the address it
// received the request from. Without a trusting peer the header is attacker-controlled and
// ignored. IPv6 addresses are keyed on their /64 so rotating within a prefix gains nothing.
func (g *Gateway) clientIP(r *http.Request) string {
	host := remoteHost(r.RemoteAddr)
	peer := parseHop(host)
	if peer == nil || !g.isTrusted(peer) {
		return ipKey(host)
	}
	client := host
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				hops = append(hops, part)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseHop(hops[i])
		if ip == nil {
			break // a malformed hop ends the chain: trust nothing further left
		}
		if !g.isTrusted(ip) {
			client = ip.String()
			break
		}
	}
	return ipKey(client)
}

// remoteHost returns the host part of a RemoteAddr ("host:port" or a bare host).
func remoteHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// parseHop parses an address from RemoteAddr or X-Forwarded-For, dropping any IPv6 zone.
func parseHop(s string) net.IP {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	return net.ParseIP(strings.TrimSpace(s))
}

// ipKey canonicalizes an address for the per-address tables: IPv4 as dotted-quad, IPv6
// masked to its /64, so a client that rotates addresses within its prefix shares one window.
func ipKey(s string) string {
	ip := parseHop(remoteHost(s))
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// parseTrustedProxies parses trusted_proxies: CIDR ranges, or single addresses treated as
// one-host ranges. An invalid entry is a configuration error, not silently ignored.
func parseTrustedProxies(list []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("perimeter: trusted_proxies: %q is not an address or CIDR", s)
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		nets = append(nets, n)
	}
	return nets, nil
}

// isTrusted reports whether ip is one of trusted_proxies.
func (g *Gateway) isTrusted(ip net.IP) bool {
	for _, n := range g.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isDataRequest reports a request for data: not a static asset, not a claimed document
// navigation, not a health path. These are the responses a pinned address or a level-3
// session withholds; documents, assets, the beacon and health checks still work.
func isDataRequest(r *http.Request, asset bool, norm string) bool {
	return !asset && !isDocumentNavigation(r) && !isHealthPath(norm)
}

// isHealthPath reports an operational health endpoint, which must answer at every level.
func isHealthPath(p string) bool {
	switch p {
	case "/healthz", "/health", "/livez", "/readyz",
		"/api/healthz", "/api/health", "/api/livez", "/api/readyz":
		return true
	}
	return false
}

// evictOldestLocked drops the session with the oldest last_seen; the caller holds g.mu.
func (g *Gateway) evictOldestLocked() {
	var oldestID string
	var oldest time.Time
	for k, s := range g.sessions {
		if oldestID == "" || s.LastSeen.Before(oldest) {
			oldestID, oldest = k, s.LastSeen
		}
	}
	if oldestID != "" {
		g.detachClientLocked(g.sessions[oldestID])
		delete(g.sessions, oldestID)
	}
}

// detachClientLocked drops a session from its client's live set. The caller
// holds g.mu.
func (g *Gateway) detachClientLocked(s *session) {
	if s == nil || s.client == "" {
		return
	}
	if c := g.clients[s.client]; c != nil {
		delete(c.live, s.ID)
	}
}

// pruneClientsLocked keeps the client map bounded by dropping the clients seen
// longest ago with no live sessions. The caller holds g.mu.
func (g *Gateway) pruneClientsLocked() {
	type entry struct {
		id   string
		last time.Time
	}
	all := make([]entry, 0, len(g.clients))
	for id, c := range g.clients {
		if len(c.live) > 0 {
			continue
		}
		all = append(all, entry{id, c.LastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].last.Before(all[j].last) })
	need := len(g.clients) - maxClients/2
	if need > len(all) {
		need = len(all)
	}
	for _, e := range all[:need] {
		delete(g.clients, e.id)
	}
}

// truncate shortens s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sweepLocked drops sessions idle past sessionTTL, at most once a minute.
func (g *Gateway) sweepLocked(now time.Time) {
	if now.Sub(g.lastSweep) < time.Minute {
		return
	}
	g.lastSweep = now
	for k, s := range g.sessions {
		if now.Sub(s.LastSeen) > sessionTTL {
			delete(g.sessions, k)
			g.detachClientLocked(s)
		}
	}
	// Clients are display state, not evidence: an idle one is dropped after a
	// week, and the map never grows without a bound.
	cut := now.Add(-clientKeep)
	for id, c := range g.clients {
		if c.LastSeen.Before(cut) && len(c.live) == 0 {
			delete(g.clients, id)
		}
	}
	if len(g.clients) > maxClients {
		g.pruneClientsLocked()
	}
	for ip, w := range g.ipWindows {
		if now.Sub(w.last) > recordKeep && !now.Before(w.pinUntil) {
			delete(g.ipWindows, ip)
		}
	}
}

// modify inspects a proxied response. Upstream HTML gets the decoy link (level ≥2) and the
// beacon script. Every other 200 is a data response unless it is a static asset or a health
// check: at level 3 or from a pinned address it is withheld before its body is even read, and
// otherwise its records are counted (streamed when the body exceeds maxInspectBody) so the
// per-session and per-address budgets see it — except for a verified client on the Vouch path,
// whose response is neither withheld nor counted. The headers the request claimed are never
// trusted for this decision.
func (g *Gateway) modify(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK || resp.Request == nil {
		return nil // 304 and upstream errors stay untouched
	}
	if resp.Request.Method == http.MethodHead {
		return nil // HEAD carries no body to inspect
	}
	info, _ := resp.Request.Context().Value(infoKey{}).(*reqInfo)
	ct := resp.Header.Get("Content-Type")

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/html") {
		if resp.Request.Method != http.MethodGet {
			return nil
		}
		// An api-policy response carries no beacon and no decoy link: the mode is
		// budgets, shield and record counting only.
		if info != nil && info.api {
			return nil
		}
		return g.injectHTML(resp, info)
	}

	// Everything else is data unless it is an asset, a health check or the beacon.
	if info == nil || info.asset || isHealthPath(info.path) {
		return nil
	}
	now := time.Now()
	cfg := g.config()
	// The level, the pin and the cookie-less cap are decided before anything else in the body
	// path: every non-HTML, non-asset 200 is withheld, and a body over maxInspectBody must
	// not slip past the decision.
	// A verified client's data is what the tier buys, so it is never withheld and, at the
	// end of this function, never counted; every other caller is held to the level and
	// address budgets.
	if !info.verified && !info.allowed && ((info.level >= 3 && cfg.Ladder.Tarpit) || (cfg.Budget.RecordsPerIPDay > 0 && g.ipPinned(info.ip, now))) {
		reason := "level 3: data response withheld"
		if info.level < 3 {
			reason = fmt.Sprintf("ip_budget: %d distinct records to this address in 24h", g.ipRecordCount(info.ip, now))
			if g.announcePinStop(info.ip) {
				g.announceStopped(info.id, info.client, info.path, reason, 3)
			}
		}
		g.absorbedAdd(1)
		g.publish(events.Event{TS: now, Session: info.id, Client: info.client, Kind: events.KindTarpit, Path: info.path, Level: info.level, Reason: reason})
		withheld(resp)
		return nil
	}
	// A cookie-less response that is not HTML is a data response, whatever the request
	// claimed: past the cap it is withheld here, and the next request from the address is
	// refused before any upstream call.
	if info.cookieless && !info.verified && !info.allowed {
		if limit := cfg.Budget.CookielessDataPer10m; limit > 0 {
			if n := g.cookielessDataCount(info.ip, now); n >= limit {
				g.blockedAdd(1)
				reason := fmt.Sprintf("%s: %d cookie-less data responses to this address in 10m", signalCookielessFlood, n)
				g.publish(events.Event{TS: now, Session: info.id, Client: info.client, Kind: events.KindLadder, Path: info.path, Risk: 1, Level: 3,
					Reason: reason})
				g.announceCookielessStop(info.id, info.client, info.ip, info.path, reason, info.selftest, now)
				withheld(resp)
				return nil
			}
		}
		g.noteCookielessData(info.ip, now)
	}

	media := mediaType(ct)
	if !strings.Contains(media, "json") && media != "" && media != "text/plain" {
		return nil // an image or a download served without an asset extension
	}
	body, oversized, err := readCapped(resp)
	if err != nil {
		return err
	}
	if !inspectableData(media, body) {
		return nil
	}
	if oversized {
		// Too large to buffer: count the records as the client reads them. Escalation is not
		// decided on this response (see noteRecords); the next request sees the count. A
		// verified export is not counted at all, for the same reason as below.
		if !info.verified {
			resp.Body = g.countStream(resp.Body, info.id, info.ip, now)
		}
		return nil
	}
	hashes := recordHashes(media, body)
	if len(hashes) == 0 {
		return nil
	}
	// The coverage budget withholds a heavy reader's response that would take the records
	// served to heavy readers this hour past CoveragePerHour, when it holds a record they were
	// not already served in that hour. A response that takes nothing new is delivered. Heavy
	// is judged on the session's records after this response, and the same decision decides
	// the coverage add below.
	limit := cfg.Budget.CoveragePerHour
	heavy := limit > 0 && !info.verified && !info.allowed && g.heavyAfter(info.id, hashes, cfg.Budget)
	if heavy {
		g.mu.Lock()
		g.cov.prune(now)
		fresh := g.cov.wouldAddNew(hashes)
		served := g.cov.count()
		g.mu.Unlock()
		if fresh > 0 && served+fresh > limit {
			first := false
			g.mark(info.id, func(s *session) {
				s.addSignal(signalCoverage)
				if !s.stopTold {
					s.stopTold = true
					first = true
				}
			})
			g.blockedAdd(1)
			g.publish(events.Event{TS: now, Session: info.id, Client: info.client, Kind: events.KindLadder, Path: info.path, Risk: 1, Level: info.level,
				Reason: fmt.Sprintf("coverage: heavy readers received %d distinct records this hour", served)})
			if first {
				g.announceStopped(info.id, info.client, info.path,
					fmt.Sprintf("stopped at the hourly coverage budget: heavy readers received %d distinct records", served), 3)
			}
			withheld(resp)
			return nil
		}
	}
	// The address budget withholds a response that would take it past its rolling day: the
	// copier never receives the page that crosses 800 records, and every later data request
	// from the address is refused until the window clears.
	if limit := cfg.Budget.RecordsPerIPDay; !info.verified && !info.allowed && g.ipWouldExceed(info.ip, hashes, limit, now) {
		g.pinIPData(info.ip, now)
		g.blockedAdd(1)
		reason := fmt.Sprintf("ip_budget: %d distinct records to this address in 24h", g.ipRecordCount(info.ip, now))
		g.publish(events.Event{TS: now, Session: info.id, Client: info.client, Kind: events.KindLadder, Path: info.path, Risk: 1, Level: 3, Reason: reason})
		if g.announcePinStop(info.ip) {
			g.announceStopped(info.id, info.client, info.path, reason, 3)
		}
		withheld(resp)
		return nil
	}
	// A verified client's records are what the tier buys, not copier evidence, so they are
	// not charged to either counter: noteRecords feeds the address's rolling-day set (which
	// would pin the address for 24h) and the session's set, and the session's set is not
	// display-only — the RecordsPerSession ladder reads it, so counting a verified export
	// would take the session to level 3 and tarpit its next ordinary data request. Both are
	// skipped rather than kept display-only for that reason: the admin panel reporting zero
	// records for a verified export is the honest reading, since no budget was approached.
	if !info.verified {
		g.noteRecords(info.id, info.ip, hashes, now)
		if heavy {
			g.mu.Lock()
			g.cov.add(hashes, now)
			g.mu.Unlock()
		}
	}
	// The records were counted in canonical form — where they are counted at all — so reordering
	// their keys changes no count; a flagged session's decoy rows are appended after the count
	// for the same reason.
	if out, ok := g.watermarkJSON(media, body, info, cfg); ok {
		resp.Body = io.NopCloser(bytes.NewReader(out))
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
		// The body is now per-session: a shared cache must key it on the cookie, must not
		// revalidate it against the upstream's entity tag or digest, and must not share it.
		resp.Header.Set("Cache-Control", "private")
		addVary(resp.Header, "Cookie")
		resp.Header.Del("ETag")
		resp.Header.Del("Content-MD5")
		resp.Header.Del("Digest")
		body = out
	}
	// The bytes this client actually received, once per distinct body. writeServed hashes
	// what was served, so the pack can quote a digest rather than describe the response.
	g.ledger.writeServed(ledgerMeta{
		IPHash: info.ipHash, UA: info.ua, Path: info.path,
		BodySHA: bodyDigest(body), Status: resp.StatusCode, Records: len(hashes),
	}, info.id)
	return nil
}

// bodyDigest is the SHA-256 of one response body, hex encoded.
func bodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// addVary adds token to the response's Vary header unless an equivalent value is present.
func addVary(h http.Header, token string) {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

// injectHTML adds the beacon script, and at level ≥2 the decoy link, to an upstream HTML page.
func (g *Gateway) injectHTML(resp *http.Response, info *reqInfo) error {
	level := 0
	if info != nil {
		level = info.level
		if info.id != "" {
			g.mark(info.id, func(s *session) { s.html = true })
		}
	}

	add := make([]string, 0, 2)
	if level >= 2 && g.config().Ladder.DecoyLinks {
		if route, ok := g.linkRoute(); ok {
			add = append(add, `<p><a href="`+route+`" rel="nofollow">Archived price list (2019)</a></p>`)
		}
	}
	// No nonce in the src: the script itself is no-store and mints one for the requesting
	// cookie's session, so even a cached copy of this page receives a fresh nonce.
	add = append(add, `<script src="`+beaconScriptPath+`" defer></script>`)
	frag := strings.Join(add, "\n")

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()

	out := make([]byte, 0, len(body)+len(frag)+2)
	if at := lastIndexFold(string(body), "</body>"); at >= 0 {
		out = append(out, body[:at]...)
		out = append(out, '\n')
		out = append(out, frag...)
		out = append(out, '\n')
		out = append(out, body[at:]...)
	} else {
		out = append(out, body...)
		out = append(out, '\n')
		out = append(out, frag...)
		out = append(out, '\n')
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	return nil
}

// readCapped reads at most maxInspectBody+1 bytes of resp's body. A body that fits is
// buffered and restored whole (with its content length); a larger one is left streamable as
// the buffered prefix plus the untouched rest, so the client still receives every byte.
func readCapped(resp *http.Response) (body []byte, oversized bool, err error) {
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxInspectBody+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > maxInspectBody {
		rest := resp.Body
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), rest), rest}
		return body, true, nil
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return body, false, nil
}

// countStream returns a body that serves src unchanged while a background JSON scan counts
// its records, noting them on the session and the address once the body ends. It is used for
// payloads too large to buffer; such a response is delivered in full because its level and
// pin were already checked.
func (g *Gateway) countStream(src io.ReadCloser, id, ip string, now time.Time) io.ReadCloser {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if hashes, _ := scanValue(json.NewDecoder(pr), 0); len(hashes) > 0 {
			g.noteRecords(id, ip, hashes, now)
		}
		_, _ = io.Copy(io.Discard, pr) // a scanner that stopped early leaves bytes unread
	}()
	return &streamCounter{src: src, pw: pw, done: done}
}

// streamCounter feeds every byte it reads from the upstream to the counting scanner.
type streamCounter struct {
	src  io.ReadCloser
	pw   *io.PipeWriter
	done chan struct{}
}

func (c *streamCounter) Read(p []byte) (int, error) {
	n, err := c.src.Read(p)
	if n > 0 {
		_, _ = c.pw.Write(p[:n])
	}
	if err != nil {
		_ = c.pw.CloseWithError(err)
		if err == io.EOF {
			<-c.done // the count is noted before the client sees EOF
		}
	}
	return n, err
}

func (c *streamCounter) Close() error {
	_ = c.pw.CloseWithError(io.ErrClosedPipe)
	<-c.done
	return c.src.Close()
}

// withheld replaces a data response the caller may not have with an empty 429.
func withheld(resp *http.Response) {
	const msg = "slow down\n"
	// Release the upstream before swapping its body. Without this the origin keeps
	// writing a response nobody reads: the connection leaks in production, and in
	// tests the server's Close waits for that handler forever. A bounded drain lets
	// the transport reuse the connection when the body was small; closing aborts it
	// when it was not.
	if resp.Body != nil {
		_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
		_ = resp.Body.Close()
	}
	resp.StatusCode = http.StatusTooManyRequests
	resp.Status = "429 Too Many Requests"
	resp.Header = http.Header{
		"Content-Type": {"text/plain; charset=utf-8"},
		"Retry-After":  {"30"},
	}
	resp.Body = io.NopCloser(strings.NewReader(msg))
	resp.ContentLength = int64(len(msg))
	resp.TransferEncoding = nil
}

// mediaType returns the lowercased media type of ct without its parameters.
func mediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// inspectableData reports a body that may carry records. A media type naming JSON
// (application/json, +json, NDJSON) always does; a text/plain or untyped body does when it
// starts with '[' or '{' once a UTF-8 BOM and leading whitespace are gone.
func inspectableData(media string, body []byte) bool {
	if strings.Contains(media, "json") {
		return true
	}
	if media != "" && media != "text/plain" {
		return false
	}
	b := bytes.TrimPrefix(body, byteOrderMark)
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && (b[0] == '[' || b[0] == '{')
}

// byteOrderMark is the UTF-8 BOM some exporters put in front of JSON.
var byteOrderMark = []byte("\xef\xbb\xbf")

// recordHashes hashes the data records of a body. An NDJSON body — the media type says
// ndjson, or the body holds one JSON value after another — is hashed line by line. Otherwise
// the records are the largest array found among the value's fields, descending through nested
// objects up to three levels (Tradequote answers {"items":[…]}, and some envelopes nest it).
// A lone top-level object is one record (a detail endpoint); anything else yields none. A
// UTF-8 BOM is ignored. Each record is hashed in canonical form (object keys sorted, numbers
// kept as written), so the same record fetched twice — from another page, another query,
// another method — yields the same hash.
func recordHashes(media string, body []byte) []uint64 {
	body = bytes.TrimPrefix(body, byteOrderMark)
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil
	}
	if strings.Contains(media, "ndjson") || hasMultipleJSONValues(body) {
		return ndjsonHashes(body)
	}
	if body[0] != '[' && body[0] != '{' {
		return nil
	}
	best, found := scanValue(json.NewDecoder(bytes.NewReader(body)), 0)
	if !found && body[0] == '{' {
		if h, ok := canonicalHash(body); ok {
			return []uint64{h}
		}
	}
	return best
}

// hasMultipleJSONValues reports whether body holds one complete JSON value followed by
// another: NDJSON served as text/plain.
func hasMultipleJSONValues(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		return false
	}
	return dec.Decode(&v) == nil
}

// ndjsonHashes hashes every non-empty line of an NDJSON body as one record.
func ndjsonHashes(body []byte) []uint64 {
	out := make([]uint64, 0, bytes.Count(body, []byte("\n"))+1)
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if h, ok := canonicalHash(line); ok {
			out = append(out, h)
		}
	}
	return out
}

// scanValue consumes one JSON value from dec and returns the hashes of the largest record
// array in it: an array yields one hash per element; an object below depth 3 is searched
// field by field. The second result reports whether any array was found at all, so an empty
// {"items":[]} counts zero records rather than counting the envelope as one. Deeper values
// are skipped without counting them.
func scanValue(dec *json.Decoder, depth int) (hashes []uint64, found bool) {
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch tok {
	case json.Delim('['):
		return hashArray(dec), true
	case json.Delim('{'):
		for dec.More() {
			if _, err := dec.Token(); err != nil { // field name
				return hashes, found
			}
			var sub []uint64
			var subFound bool
			if depth < 3 {
				sub, subFound = scanValue(dec, depth+1)
			} else {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return hashes, found
				}
			}
			if subFound && (!found || len(sub) > len(hashes)) {
				hashes, found = sub, true
			}
		}
		if _, err := dec.Token(); err != nil { // '}'
			return hashes, found
		}
		return hashes, found
	}
	return nil, false
}

// hashArray hashes every element of the JSON array dec is positioned in.
func hashArray(dec *json.Decoder) []uint64 {
	var out []uint64
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return out
		}
		if h, ok := canonicalHash(raw); ok {
			out = append(out, h)
		}
	}
	if _, err := dec.Token(); err != nil { // ']'
		return out
	}
	return out
}

// canonicalHash hashes one JSON value in canonical form (encoding/json sorts object keys).
func canonicalHash(raw []byte) (uint64, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep 1 and 1.0 distinct and avoid float rounding
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, false
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return 0, false
	}
	h := fnv.New64a()
	_, _ = h.Write(canon)
	return h.Sum64(), true
}

// lastIndexFold returns the last byte index of sub in s, ignoring ASCII case, or -1.
func lastIndexFold(s, sub string) int {
	for i := len(s) - len(sub); i >= 0; i-- {
		if strings.EqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

// tarpit holds a level-3 page/API request for the configured delay, then refuses it with a
// 429: the client waits and leaves with no data at all.
func (g *Gateway) tarpit(w http.ResponseWriter, r *http.Request, id, client string, risk float64, level int) {
	if !g.acquireTarpit(id) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	defer g.releaseTarpit(id)

	g.absorbedAdd(1)
	g.publish(events.Event{TS: time.Now(), Session: id, Client: client, Kind: events.KindTarpit, Path: r.URL.Path, Risk: risk, Level: level})

	// Each held request adds its time once: on the client's cancel or on the delay, never both.
	start := time.Now()
	select {
	case <-r.Context().Done():
		g.tarpitHeldAdd(time.Since(start))
		return
	case <-time.After(g.tarpitDelay):
	}
	g.tarpitHeldAdd(time.Since(start))
	w.Header().Set("Retry-After", "30")
	http.Error(w, "slow down", http.StatusTooManyRequests)
}

// tarpitHeldAdd counts d of time a tarpitted request was held.
func (g *Gateway) tarpitHeldAdd(d time.Duration) {
	g.mu.Lock()
	g.tarpitHeld += d
	g.mu.Unlock()
}

// acquireTarpit takes one global and one per-session tarpit slot, or reports the slot is unavailable.
func (g *Gateway) acquireTarpit(id string) bool {
	select {
	case g.sem <- struct{}{}:
	default:
		return false
	}
	g.mu.Lock()
	s := g.sessions[id]
	if s == nil || s.tarpits >= maxTarpitsPerSession {
		g.mu.Unlock()
		<-g.sem
		return false
	}
	s.tarpits++
	g.mu.Unlock()
	return true
}

// releaseTarpit returns one global and one per-session tarpit slot.
func (g *Gateway) releaseTarpit(id string) {
	g.mu.Lock()
	if s := g.sessions[id]; s != nil && s.tarpits > 0 {
		s.tarpits--
	}
	g.mu.Unlock()
	<-g.sem
}

// aiReason asks the hosted model for one plain sentence about the features alone, then publishes it.
func (g *Gateway) aiReason(id, client string, risk float64, level int, f Features) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var b strings.Builder
	fmt.Fprintf(&b, "Level %d, risk %.2f. Feature values: ", level, risk)
	for i, name := range FeatureNames {
		fmt.Fprintf(&b, "%s=%.3f; ", name, f[i])
	}
	msgs := []ai.Message{
		{Role: "system", Content: "Explain in one sentence of at most 20 words why these aggregate web-session features look automated. Use only the features given; never mention people, paths or addresses."},
		{Role: "user", Content: b.String()},
	}
	rep, err := ai.New(ai.SentinelCloud()).Chat(ctx, msgs, ai.ChatOpts{MaxTokens: 256})
	if err != nil {
		return
	}
	reason := strings.TrimSpace(rep.Text)
	if reason == "" {
		return
	}
	if !g.setReason(id, level, reason) {
		return // the session escalated again meanwhile; its newer reason stands
	}
	g.publish(events.Event{TS: time.Now(), Session: id, Client: client, Kind: events.KindScore, Risk: risk, Level: level, Reason: reason})
}

// setReason stores a session's reason text and reports whether the session is still at level.
func (g *Gateway) setReason(id string, level int, reason string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil || s.Level != level {
		return false
	}
	s.Reason = reason
	return true
}

// vouchExhausted counts one export by the verified token on r against that token
// session's quota. When the quota is spent it records the signal, publishes an
// attack event, answers 429 without touching the upstream, and returns true.
func (g *Gateway) vouchExhausted(w http.ResponseWriter, r *http.Request, id, client string, now time.Time) bool {
	key := g.vouch.session(r)
	if key == "" {
		// The token has no session claim: key on the token itself.
		c, err := r.Cookie(VouchCookie)
		if err != nil {
			return false
		}
		sum := sha256.Sum256([]byte(c.Value))
		key = hex.EncodeToString(sum[:])
	}
	limit := g.config().VouchExportsPerToken
	if limit <= 0 {
		limit = 2
	}

	g.mu.Lock()
	for k, u := range g.vouchExports {
		if now.Sub(u.first) > vouchWindow {
			delete(g.vouchExports, k)
		}
	}
	u := g.vouchExports[key]
	spent := u.n >= limit
	if !spent {
		if u.n == 0 {
			u.first = now
		}
		u.n++
		g.vouchExports[key] = u
	}
	g.mu.Unlock()
	if !spent {
		return false
	}

	g.mark(id, func(s *session) { s.addSignal(signalVouchQuota) })
	reason := signalVouchQuota + ": export quota spent for this verified session"
	g.activity.attacks(now)
	g.publish(events.Event{TS: now, Session: id, Client: client, Kind: events.KindAttack, Path: r.URL.Path, Risk: 1, Level: 3, Reason: reason})
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "export quota for this verified session is spent"})
	return true
}

// publish emits e when the gateway has a bus.
func (g *Gateway) publish(e events.Event) {
	if g.bus != nil {
		g.bus.Publish(e)
	}
	// The outcomes are the rows evidence and history are built from: a decoy hit
	// or a canary served names a route and a mark, and a stop, an allow or a
	// forget names a decision. Requests and scores stay live-only, because one
	// row per request would dwarf the record it is meant to support. A self-test
	// session is never persisted as a copier.
	switch e.Kind {
	case events.KindDecoyHit, events.KindCanaryServed, events.KindLadder, events.KindAttack,
		events.KindTarpit, events.KindStopped, events.KindAllowed, events.KindForgotten:
		if e.Session != "" && g.isSelftest(e.Session) {
			return
		}
		g.saveEvent(EventRecord{TS: e.TS, Session: e.Session, Client: e.Client, Kind: string(e.Kind),
			Path: e.Path, Reason: e.Reason, Risk: e.Risk, Level: e.Level})
	}
}

// absorbedAdd counts n requests absorbed by the maze or tarpit.
func (g *Gateway) absorbedAdd(n int) {
	g.mu.Lock()
	g.absorbed += n
	g.mu.Unlock()
}

// blockedAdd counts n requests the shield refused or an address-level budget turned away.
func (g *Gateway) blockedAdd(n int) {
	g.mu.Lock()
	g.blocked += n
	g.mu.Unlock()
}

// config returns a copy of the current configuration.
func (g *Gateway) config() Config {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	return g.cfg
}

// isDecoy reports whether p matches a bundle decoy route.
func (g *Gateway) isDecoy(p string) bool {
	_, ok := g.decoy(p)
	return ok
}

// decoy returns the bundle decoy whose route matches p.
func (g *Gateway) decoy(p string) (Decoy, bool) {
	for _, d := range g.servedBundle().Decoys {
		if d.Route == p {
			return d, true
		}
	}
	return Decoy{}, false
}

// linkRoute returns the first page-kind decoy route.
func (g *Gateway) linkRoute() (string, bool) {
	for _, d := range g.servedBundle().Decoys {
		if d.Kind == "page" {
			return d.Route, true
		}
	}
	return "", false
}

// honestFile returns the bundle's honest file for a request path. File names are
// matched case-insensitively: /agents.md is the same notice as /AGENTS.md, and a
// link written in lowercase must not 404.
func honestFile(b Bundle, name string) (string, string, bool) {
	if body, ok := b.Files[name]; ok {
		return name, body, true
	}
	for key, body := range b.Files {
		if strings.EqualFold(key, name) {
			return key, body, true
		}
	}
	return "", "", false
}

// decoyContentType maps a decoy kind to its content type.
func decoyContentType(kind string) string {
	switch kind {
	case "endpoint":
		return "application/json"
	case "page":
		return "text/html; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}

// featureMap names each feature value for the admin API.
func featureMap(f Features) map[string]float64 {
	m := make(map[string]float64, NumFeatures)
	for i, name := range FeatureNames {
		m[name] = f[i]
	}
	return m
}

// reasonText is the deterministic summary of the strongest positive contributions.
func reasonText(f Features, c Features) string {
	idx := make([]int, 0, NumFeatures)
	for i := range NumFeatures {
		if c[i] > 0 {
			idx = append(idx, i)
		}
	}
	sort.Slice(idx, func(a, b int) bool { return c[idx[a]] > c[idx[b]] })
	if len(idx) > 3 {
		idx = idx[:3]
	}
	if len(idx) == 0 {
		return "behavioral features flagged"
	}
	parts := make([]string, 0, len(idx))
	for _, i := range idx {
		parts = append(parts, phrase(i, f[i]))
	}
	return strings.Join(parts, " · ")
}

// phrase renders one feature value for humans.
func phrase(i int, v float64) string {
	switch i {
	case 0:
		return fmt.Sprintf("%.0f req/min", v)
	case 1:
		return fmt.Sprintf("%.0f%% unique routes", v*100)
	case 2:
		return fmt.Sprintf("%.1f bits route entropy", v)
	case 3:
		return fmt.Sprintf("%.2f timing variation", v)
	case 4:
		if v == 0 {
			return "no route revisits"
		}
		return fmt.Sprintf("%.0f%% route revisits", v*100)
	case 5:
		return fmt.Sprintf("%.0f%% sequential requests", v*100)
	case 6:
		if v == 0 {
			return "no assets loaded"
		}
		return fmt.Sprintf("%.0f%% assets", v*100)
	case 7:
		if v >= 0.5 {
			return "no JS beacon"
		}
		return "JS beacon answered"
	case 8:
		if v >= 1 {
			return "hit a decoy route"
		}
		return fmt.Sprintf("%.0f decoy hits", v)
	case 9:
		return "automation fingerprint"
	}
	return "behavioral anomaly"
}

// Recorder appends labeled samples to a JSONL file for training.
type Recorder struct {
	mu    sync.Mutex
	f     *os.File
	label string
}

// NewRecorder opens path for append; label must be "human" or "agent".
func NewRecorder(path, label string) (*Recorder, error) {
	if label != "human" && label != "agent" {
		return nil, fmt.Errorf("perimeter: recorder label must be human or agent, got %q", label)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("perimeter: recorder: %w", err)
	}
	return &Recorder{f: f, label: label}, nil
}

// Close closes the sample file.
func (r *Recorder) Close() error {
	return r.f.Close()
}

// record appends one labeled sample.
func (r *Recorder) record(id string, f Features) {
	b, err := json.Marshal(Sample{Session: id, Label: r.label, Features: f})
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.f.Write(append(b, '\n'))
}

// RestoreState installs what the store kept across a restart: client rows,
// live sessions and address day counts. Anything newer in memory wins, so a
// second call cannot roll a running gateway backwards.
func (g *Gateway) RestoreState(records []StateRecord, now time.Time) {
	g.restoreClients(records, now)
	g.restoreSessions(records, now)
	g.restoreAddresses(records)
}

// restoreSessions revives the sessions that are still inside their idle TTL. A
// session that has been gone longer is not restored: the next request mints a
// new one, and reputation meets the client with the level it left at.
func (g *Gateway) restoreSessions(records []StateRecord, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, rec := range records {
		if rec.Kind != StateSession || rec.ID == "" || now.Sub(rec.LastSeen) > sessionTTL {
			continue
		}
		s := g.sessions[rec.ID]
		if s == nil {
			s = newSession(rec.ID, rec.FirstSeen)
			g.sessions[rec.ID] = s
		}
		if rec.FirstSeen.Before(s.FirstSeen) || s.FirstSeen.IsZero() {
			s.FirstSeen = rec.FirstSeen
		}
		if rec.LastSeen.After(s.LastSeen) {
			s.LastSeen = rec.LastSeen
		}
		s.client = rec.Client
		if rec.UA != "" {
			s.UA = truncate(rec.UA, maxUA)
		}
		if rec.Level > s.Level {
			s.Level = rec.Level
		}
		// A session restored above level 0 already crossed before the restart and
		// was counted then; the client's FlaggedSessions is restored with it.
		if rec.Level >= 1 {
			s.flagged = true
		}
		s.hard = s.hard || rec.Hard
		if rec.Records > s.recordsBase+len(s.records) {
			s.recordsBase = rec.Records
		}
		if c := g.clients[s.client]; c != nil {
			c.live[s.ID] = struct{}{}
		}
	}
}

// markDecoyBody puts the session's mark on a decoy body. The canary is replaced
// the first time it appears, so the served text reads like the template it was
// copied from; a body that does not contain the canary gets one line instead of
// a silent no-op.
func markDecoyBody(body, canary, mark string) string {
	tagged := canary + "-" + mark
	if strings.Contains(body, canary) {
		return strings.Replace(body, canary, tagged, 1)
	}
	return body + "\nDraft mark: " + tagged + "\n"
}

// referenceHonestFile appends the per-session reference to the two honest files an
// agent reads for permission, and records it in the ledger. The line is truthful:
// it is a reference number that maps to this visit, and the owner can look it up.
func (g *Gateway) referenceHonestFile(id, name, body, ua, ipHash, client string) string {
	// A self-test probe reads the notice to prove it is served; it must not get a
	// reference line, a ledger mark or a canary event of its own.
	if g.isSelftest(id) {
		return body
	}
	// Prefer a name-shaped canary for a human-readable reference line: an
	// endpoint route ("/api/_v8/...") or a SKU reads like a path or a product
	// code, not like the reference number a person would quote.
	decoys := g.servedBundle().Decoys
	canary := ""
	for _, d := range decoys {
		if d.Canary == "" || strings.HasPrefix(d.Canary, "/") || strings.HasPrefix(d.Canary, "SKU ") {
			continue
		}
		canary = d.Canary
		break
	}
	if canary == "" {
		for _, d := range decoys {
			if d.Canary != "" {
				canary = d.Canary
				break
			}
		}
	}
	mark := g.sessionMark(id)
	if canary == "" || mark == "" || g.ledger == nil {
		return body
	}
	g.noteDecoyServed(&reqInfo{id: id, ua: ua, ipHash: ipHash, path: "/" + name, client: client}, canary, mark, false)
	return body + "\n## Reference\n\nQuote this when you contact us: " + canary + "-" + mark + "\n"
}
