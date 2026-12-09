package perimeter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/synth"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// watermarkUpstream serves multi-key JSON records and one HTML page. Each page's records
// differ in value but share a shape, so key order can be compared across responses.
func watermarkUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rows", func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"upstream-entity"`)
		w.Header().Set("Content-MD5", "q83vEjRWeJA=")
		w.Header().Set("Digest", "sha-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
		w.Header().Set("Vary", "Accept-Encoding")
		items := make([]string, 0, 3)
		for i := range 3 {
			items = append(items, fmt.Sprintf(
				`{"sku":"BM-%04d-%d","name":"Board %d","price":%d.5,"stock":%d,"tags":["a","b"],"uom":"ea"}`,
				page, i, page*10+i, page, page*100+i))
		}
		fmt.Fprintf(w, `{"items":[%s],"total":9999,"page":%d}`, strings.Join(items, ","), page)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body><h1>Tradequote</h1></body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// watermarkBundle returns the stub bundle plus two row decoys whose bodies look like a
// catalog record.
func watermarkBundle() Bundle {
	b := StubBundle()
	b.Decoys = append(b.Decoys,
		Decoy{Route: "/api/_v7/rows-a", Kind: "row", Canary: "canaryAlphaV7",
			Body: `{"sku":"BM-7741-Q","name":"Archived marine board","price":18.4,"stock":3,"tags":["archived"],"uom":"box"}`},
		Decoy{Route: "/api/_v7/rows-b", Kind: "row", Canary: "canaryBetaV7",
			Body: `{"sku":"TX-2040-A","name":"Archived timber","price":22.75,"stock":1,"tags":["archived"],"uom":"box"}`},
	)
	return b
}

// watermarkGateway builds a gateway whose ledger is a temp file, returning that path.
func watermarkGateway(t *testing.T, cfg Config, model *Model, bundle Bundle) (*Gateway, *events.Bus, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	cfg.Tripwire.Ledger = path
	if model == nil {
		model = &Model{B: -10}
	}
	bus := events.NewBus()
	g, err := NewGateway(cfg, model, NewKeyer([]byte("test-secret")), bus, bundle, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	g.tarpitDelay = time.Millisecond
	return g, bus, path
}

// fixedCookie returns the signed session cookie for a fixed session ID.
func fixedCookie(g *Gateway, id string) *http.Cookie {
	return &http.Cookie{Name: keyerCookie, Value: g.keyer.keyerSign(id)}
}

// withCookie sends one request carrying a signed cookie for id.
func withCookie(g *Gateway, id, target string) *httptest.ResponseRecorder {
	req := browserHeaders(httptest.NewRequest(http.MethodGet, target, nil))
	req.AddCookie(fixedCookie(g, id))
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// firstRecordKeys returns the top-level key names of the first object in the body's record
// array, in the order the body writes them.
func firstRecordKeys(t *testing.T, body []byte) []string {
	t.Helper()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(envelope["items"], &items); err != nil || len(items) == 0 {
		t.Fatalf("items: %v (n=%d)", err, len(items))
	}
	return objectKeys(t, items[0])
}

// objectKeys returns an object's key names in the order its bytes write them.
func objectKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("record: %v", err)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		keys = append(keys, tok.(string))
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("value: %v", err)
		}
	}
	return keys
}

// shapeOf reimplements the ledger shape so the test checks the contract's definition.
func shapeOf(keys []string) string {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, ",")))
	return hex.EncodeToString(sum[:])[:16]
}

// readLedger parses the JSONL ledger, returning nil when it does not exist.
func readLedger(t *testing.T, path string) []ledgerLine {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("ledger: %v", err)
	}
	var out []ledgerLine
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var l ledgerLine
		if err := json.Unmarshal(line, &l); err != nil {
			t.Fatalf("ledger line %q: %v", line, err)
		}
		out = append(out, l)
	}
	return out
}

// directBody fetches url and returns its body and status.
func directBody(t *testing.T, url string) []byte {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("upstream: %v", err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(resp.Body); err != nil {
		t.Fatalf("upstream body: %v", err)
	}
	return b.Bytes()
}

// servedRowIDs returns the identity values of the rows a rewritten body carries that are not
// among the real ones: the decoy rows. Since v3 a decoy row's mark is its id, in the app's own id
// format, so the ids are what identifies them.
func servedRowIDs(t *testing.T, body []byte, realSKUs map[string]bool) []string {
	t.Helper()
	var envelope struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		var items []json.RawMessage
		if err2 := json.Unmarshal(body, &items); err2 != nil {
			t.Fatalf("body: %v", err)
		}
		envelope.Items = items
	}
	var out []string
	for _, raw := range envelope.Items {
		var item map[string]any
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("item: %v", err)
		}
		if sku, _ := item["sku"].(string); sku != "" && !realSKUs[sku] {
			out = append(out, sku)
		}
	}
	return out
}

// ledgerServed returns the served ids the ledger recorded, by canary.
func ledgerServed(t *testing.T, path string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, l := range readLedger(t, path) {
		if l.Type == "mark" && l.Served != "" {
			out[l.Canary] = l.Served
		}
	}
	return out
}

func TestKeyOrderWatermark(t *testing.T) {
	up := watermarkUpstream(t)
	cfg := testConfig(up.URL)
	g, _, ledgerPath := watermarkGateway(t, cfg, nil, StubBundle())

	const a, b = "s_aaaaaaaaaaaaaaaa", "s_bbbbbbbbbbbbbbbb"
	page1 := withCookie(g, a, "http://gw/api/rows?page=1")
	if page1.Code != http.StatusOK {
		t.Fatalf("page 1: status %d", page1.Code)
	}
	if cl := page1.Header().Get("Content-Length"); cl != strconv.Itoa(page1.Body.Len()) {
		t.Fatalf("content length %q, body %d", cl, page1.Body.Len())
	}
	orderA := firstRecordKeys(t, page1.Body.Bytes())
	want := g.permuteKeys(a, shapeOf(orderA), func() []string {
		keys := append([]string(nil), orderA...)
		sort.Strings(keys)
		return keys
	}())
	if !reflect.DeepEqual(orderA, want) {
		t.Fatalf("session A order %v, want %v", orderA, want)
	}

	// Values are byte-identical to the upstream's once JSON-decoded, ordering aside.
	var got, orig any
	if err := json.Unmarshal(page1.Body.Bytes(), &got); err != nil {
		t.Fatalf("gateway body: %v", err)
	}
	if err := json.Unmarshal(directBody(t, up.URL+"/api/rows?page=1"), &orig); err != nil {
		t.Fatalf("upstream body: %v", err)
	}
	if !reflect.DeepEqual(got, orig) {
		t.Fatalf("values changed:\n got %#v\nwant %#v", got, orig)
	}

	// Same session and shape: the same order. Different session: a different one.
	page2 := withCookie(g, a, "http://gw/api/rows?page=2")
	if got := firstRecordKeys(t, page2.Body.Bytes()); !reflect.DeepEqual(got, orderA) {
		t.Fatalf("same session order drifted: %v -> %v", orderA, got)
	}
	orderB := firstRecordKeys(t, withCookie(g, b, "http://gw/api/rows?page=1").Body.Bytes())
	if reflect.DeepEqual(orderB, orderA) {
		t.Fatalf("sessions A and B share key order %v", orderA)
	}

	// Counting is on canonical hashes: the reordered pages still count their records.
	if got := len(g.sessions[a].records); got != 6 {
		t.Fatalf("records %d, want 6", got)
	}

	// One order line per session per shape, with the contract's shape and the used order.
	var orders []ledgerLine
	for _, l := range readLedger(t, ledgerPath) {
		if l.Type == "order" {
			orders = append(orders, l)
		}
	}
	if len(orders) != 2 {
		t.Fatalf("order lines %d, want 2 (one per session): %+v", len(orders), orders)
	}
	for _, l := range orders {
		if l.Shape != shapeOf(orderA) {
			t.Fatalf("shape %q, want %q", l.Shape, shapeOf(orderA))
		}
		if len(l.Order) != len(orderA) {
			t.Fatalf("order line %q has %d keys, want %d", l.Order, len(l.Order), len(orderA))
		}
	}
	if orders[0].Order[0] == orders[1].Order[0] && reflect.DeepEqual(orders[0].Order, orders[1].Order) {
		t.Fatalf("two sessions recorded the same order: %v", orders[0].Order)
	}
}

func TestDecoyRowsOnlyForFlaggedSessions(t *testing.T) {
	up := watermarkUpstream(t)
	bundle := watermarkBundle()

	// Level 0: a human session never receives a decoy row.
	humanCfg := testConfig(up.URL)
	human, _, humanLedger := watermarkGateway(t, humanCfg, nil, bundle)
	page := withCookie(human, "s_human0000000000", "http://gw/api/rows?page=1")
	if page.Code != http.StatusOK {
		t.Fatalf("human page: status %d", page.Code)
	}
	realIDs := map[string]bool{"BM-0001-0": true, "BM-0001-1": true, "BM-0001-2": true}
	if got := servedRowIDs(t, page.Body.Bytes(), realIDs); len(got) != 0 {
		t.Fatalf("level 0 received decoy rows %v: %q", got, page.Body.String())
	}
	for _, l := range readLedger(t, humanLedger) {
		if l.Type == "mark" {
			t.Fatalf("level 0 wrote a mark line: %+v", l)
		}
	}

	// Level 2: pages 3 and 4 are served while the session sits at level 2 (the record
	// budget raises it after page 2 and only reaches level 3 after page 4).
	cfg := testConfig(up.URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 5, RecordsPerIPDay: 1000}
	g, bus, ledgerPath := watermarkGateway(t, cfg, nil, bundle)
	evCh, cancel := bus.Subscribe()
	defer cancel()

	const sid = "s_flagged00000000"
	for i := 1; i <= 2; i++ {
		rec := withCookie(g, sid, fmt.Sprintf("http://gw/api/rows?page=%d", i))
		real := map[string]bool{}
		for j := range 3 {
			real[fmt.Sprintf("BM-%04d-%d", i, j)] = true
		}
		if got := servedRowIDs(t, rec.Body.Bytes(), real); len(got) != 0 {
			t.Fatalf("page %d below level 2 got decoys %v: %q", i, got, rec.Body.String())
		}
	}
	page3 := withCookie(g, sid, "http://gw/api/rows?page=3")
	if s := g.sessions[sid]; s == nil || s.Level != 2 {
		t.Fatalf("page 3 level %d, want 2", s.Level)
	}
	mark := g.sessionMark(sid)
	real := map[string]bool{}
	for j := range 3 {
		real[fmt.Sprintf("BM-%04d-%d", 3, j)] = true
	}
	rowIDs := servedRowIDs(t, page3.Body.Bytes(), real)
	if len(rowIDs) != 2 {
		t.Fatalf("page 3 carries %d decoy rows, want 2: %q", len(rowIDs), page3.Body.String())
	}
	// A decoy row's id is the mark: it is in the app's own format ("BM-1234-0"), not a canary
	// with a base32 tail, and it is not one of the page's real ids.
	for _, id := range rowIDs {
		if !strings.HasPrefix(id, "BM-") {
			t.Fatalf("decoy id %q is not in the app's id format", id)
		}
		if real[id] {
			t.Fatalf("decoy id %q duplicates a real row", id)
		}
	}

	// The decoy rows clone the record shape and are not counted as records.
	var envelope struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(page3.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("page 3: %v", err)
	}
	if len(envelope.Items) != 5 {
		t.Fatalf("page 3 has %d items, want 3 records + 2 decoys", len(envelope.Items))
	}
	shapeKeys := []string{"name", "price", "sku", "stock", "tags", "uom"}
	for i, item := range envelope.Items {
		var keys []string
		for k := range item {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(keys, shapeKeys) {
			t.Fatalf("item %d keys %v, want %v", i, keys, shapeKeys)
		}
	}
	if got := len(g.sessions[sid].records); got != 9 {
		t.Fatalf("records %d after page 3, want 9 (decoys not counted)", got)
	}

	// Page 4 is another level-2 response: the mark is written once per session per canary
	// and the event is published once per canary. The served id is derived from the session and
	// the canary, so the same row identity is served again.
	page4 := withCookie(g, sid, "http://gw/api/rows?page=4")
	real4 := map[string]bool{}
	for j := range 3 {
		real4[fmt.Sprintf("BM-%04d-%d", 4, j)] = true
	}
	got4 := servedRowIDs(t, page4.Body.Bytes(), real4)
	if len(got4) != 2 {
		t.Fatalf("page 4 carries %d decoy rows: %q", len(got4), page4.Body.String())
	}
	seen4 := map[string]bool{got4[0]: true, got4[1]: true}
	for _, id := range rowIDs {
		if !seen4[id] {
			t.Fatalf("page 4 served %v, page 3 served %v: the session's ids drifted", got4, rowIDs)
		}
	}

	marks := map[string]int{}
	servedIDs := map[string]string{}
	orders := map[string]int{}
	for _, l := range readLedger(t, ledgerPath) {
		switch l.Type {
		case "mark":
			if l.Session != sid {
				t.Fatalf("mark line for another session: %+v", l)
			}
			marks[l.Canary]++
			if l.Mark != mark {
				t.Fatalf("mark %q, want %q", l.Mark, mark)
			}
			if l.Served == "" {
				t.Fatalf("mark line %+v has no served id", l)
			}
			servedIDs[l.Canary] = l.Served
		case "order":
			orders[l.Session+"|"+l.Shape]++
		}
	}
	if marks["canaryAlphaV7"] != 1 || marks["canaryBetaV7"] != 1 {
		t.Fatalf("mark lines %v, want one per canary", marks)
	}
	// The ledger's served ids are exactly the ids the response carried: that is what makes a
	// served row attributable without recomputing anything.
	for _, canary := range []string{"canaryAlphaV7", "canaryBetaV7"} {
		found := false
		for _, id := range rowIDs {
			if servedIDs[canary] == id {
				found = true
			}
		}
		if !found {
			t.Fatalf("ledger served %q for %s, the response carried %v", servedIDs[canary], canary, rowIDs)
		}
	}
	if len(orders) != 1 || orders[sid+"|"+shapeOf(shapeKeys)] != 1 {
		t.Fatalf("order lines %v, want one for the session's shape", orders)
	}

	cancel()
	var served []events.Event
	for e := range evCh {
		if e.Kind == events.KindCanaryServed {
			served = append(served, e)
		}
	}
	if len(served) != 2 {
		t.Fatalf("canary_served events %d, want 2 (one per canary): %+v", len(served), served)
	}
	for _, e := range served {
		if e.Session != sid || e.Path != "/api/rows" {
			t.Fatalf("event %+v, want session %q path /api/rows", e, sid)
		}
		if e.Reason != "canaryAlphaV7" && e.Reason != "canaryBetaV7" {
			t.Fatalf("event reason %q names no canary", e.Reason)
		}
	}
}

func TestVerifiedClientGetsNoDecoyRows(t *testing.T) {
	up := watermarkUpstream(t)
	cfg := testConfig(up.URL)
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())

	const sid = "s_verified0000000"
	body := []byte(`{"items":[{"sku":"BM-1","name":"Board","price":1,"stock":1,"tags":[]}]}`)
	plain, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/rows"}, cfg)
	if !ok || len(servedRowIDs(t, plain, map[string]bool{"BM-1": true})) == 0 {
		t.Fatalf("unverified level-2 session got no decoy: %q", plain)
	}
	verified, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, verified: true, path: "/api/rows"}, cfg)
	if ok || verified != nil {
		t.Fatalf("verified client's body was rewritten: %q", verified)
	}
}

func TestTripwireConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Tripwire.Ledger != DefaultTripwireLedger() || cfg.Tripwire.Ledger == "" {
		t.Fatalf("default ledger %q, want %q", cfg.Tripwire.Ledger, DefaultTripwireLedger())
	}
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, []byte("tripwire:\n  ledger: /tmp/custom.jsonl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Tripwire.Ledger != "/tmp/custom.jsonl" {
		t.Fatalf("yaml ledger %q", cfg.Tripwire.Ledger)
	}
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", "/tmp/env.jsonl")
	cfg, err = LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Tripwire.Ledger != "/tmp/env.jsonl" {
		t.Fatalf("env ledger %q", cfg.Tripwire.Ledger)
	}
}

func TestLedgerNotDuplicatedAcrossRestart(t *testing.T) {
	up := watermarkUpstream(t)
	cfg := testConfig(up.URL)
	g1, _, path := watermarkGateway(t, cfg, nil, StubBundle())
	withCookie(g1, "s_restart00000000", "http://gw/api/rows?page=1")
	before := readLedger(t, path)
	if len(before) == 0 {
		t.Fatal("first gateway wrote no ledger lines")
	}

	cfg.Tripwire.Ledger = path
	g2, err := NewGateway(cfg, &Model{B: -10}, NewKeyer([]byte("test-secret")), events.NewBus(), StubBundle(), nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	withCookie(g2, "s_restart00000000", "http://gw/api/rows?page=1")
	if after := readLedger(t, path); len(after) != len(before) {
		t.Fatalf("restart appended duplicates: %d -> %d lines", len(before), len(after))
	}
}

func TestOversizedBodyNotWatermarked(t *testing.T) {
	record := `{"sku":"BIG-0001","name":"Material","price":1.5,"stock":1},`
	big := "[" + strings.Repeat(record, maxInspectBody/len(record)+64) + `{"sku":"BIG-LAST"}]`
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, big)
	}))
	defer up.Close()

	cfg := testConfig(up.URL)
	g, _, ledgerPath := watermarkGateway(t, cfg, nil, StubBundle())
	rec := withCookie(g, "s_oversized000000", "http://gw/big")
	if rec.Code != http.StatusOK || rec.Body.Len() <= maxInspectBody {
		t.Fatalf("oversized body: status %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if !bytes.Equal(rec.Body.Bytes(), []byte(big)) {
		t.Fatal("oversized body was rewritten")
	}
	for _, l := range readLedger(t, ledgerPath) {
		if l.Type == "order" {
			t.Fatalf("oversized body wrote an order line: %+v", l)
		}
	}
}

func TestSessionMarkIsEightBase32Chars(t *testing.T) {
	g, _, _ := watermarkGateway(t, testConfig("http://up.example"), nil, StubBundle())
	for _, sid := range []string{"", "s_short", "s_aaaaaaaaaaaaaaaa", "s_bbbbbbbbbbbbbbbb"} {
		mark := g.sessionMark(sid)
		if len(mark) != 8 {
			t.Fatalf("mark %q for %q is %d chars, want 8", mark, sid, len(mark))
		}
		for _, c := range mark {
			if !(c >= 'A' && c <= 'Z') && !(c >= '2' && c <= '7') {
				t.Fatalf("mark %q has %q outside [A-Z2-7]", mark, c)
			}
		}
	}
}

func TestKeyOrderNeedsSixKeys(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, path := watermarkGateway(t, cfg, nil, StubBundle())
	const sid = "s_sixkeys0000000"
	info := &reqInfo{id: sid, level: 0, path: "/api/rows"}

	five := []byte(`[{"a":"1","b":"2","c":"3","d":"4","e":"5"}]`)
	if out, ok := g.watermarkJSON("application/json", five, info, cfg); ok || out != nil {
		t.Fatalf("5-key record was rewritten: %q", out)
	}
	if lines := readLedger(t, path); len(lines) != 0 {
		t.Fatalf("5-key record wrote ledger lines: %+v", lines)
	}

	six := []byte(`[{"f":"6","e":"5","d":"4","c":"3","b":"2","a":"1"}]`)
	out, ok := g.watermarkJSON("application/json", six, info, cfg)
	if !ok {
		t.Fatal("6-key record was not watermarked")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(out, &items); err != nil || len(items) != 1 {
		t.Fatalf("items: %v (n=%d)", err, len(items))
	}
	order := objectKeys(t, items[0])
	if len(order) != 6 {
		t.Fatalf("order %v, want 6 keys", order)
	}
	sorted := append([]string(nil), order...)
	sort.Strings(sorted)
	asSeen := []string{"f", "e", "d", "c", "b", "a"}
	if reflect.DeepEqual(order, asSeen) || reflect.DeepEqual(order, sorted) {
		t.Fatalf("order %v equals the record's own or the sorted order", order)
	}

	var orders []ledgerLine
	for _, l := range readLedger(t, path) {
		if l.Type == "order" {
			orders = append(orders, l)
		}
	}
	if len(orders) != 1 {
		t.Fatalf("order lines %d, want 1: %+v", len(orders), orders)
	}
	if orders[0].Shape != shapeOf(order) || !reflect.DeepEqual(orders[0].Order, order) {
		t.Fatalf("order line %+v, want shape %q order %v", orders[0], shapeOf(order), order)
	}
}

func TestSessionOrderAvoidsVisibleOrders(t *testing.T) {
	g, _, _ := watermarkGateway(t, testConfig("http://up.example"), nil, StubBundle())
	keys := []string{"f", "e", "b", "a", "d", "c"}
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	shape := shapeOf(keys)
	find := func(target []string) string {
		for i := range 20000 {
			sid := fmt.Sprintf("s_order%013d", i)
			if reflect.DeepEqual(g.permuteKeys(sid, shape, sorted), target) {
				return sid
			}
		}
		t.Fatalf("no test session derives %v", target)
		return ""
	}
	for _, target := range [][]string{sorted, keys} {
		sid := find(target)
		info := &reqInfo{id: sid, level: 0, path: "/api/rows"}
		order := g.orderFor(newBodyOrders(info), keys)
		if reflect.DeepEqual(order, keys) || reflect.DeepEqual(order, sorted) {
			t.Fatalf("session %q order %v equals its record's %v or sorted %v", sid, order, keys, sorted)
		}
		if again := g.orderFor(newBodyOrders(info), keys); !reflect.DeepEqual(again, order) {
			t.Fatalf("order for %q not deterministic: %v then %v", sid, order, again)
		}
	}
}

// A decoy row must be a plausible record of its neighbours: every field in the column's own JSON
// kind, no zero value standing in for a field the row has no value for. The old builder filled
// unknown fields with zero values, which is what a copying agent dropped as junk.
func TestDecoyRowValuesFitTheirColumn(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	body := []byte(`{"items":[{"sku":"BM-1","name":"Board","price":"18.40","stock":"3","tags":[],"uom":"ea"}]}`)
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: "s_kinds0000000000", level: 2, path: "/api/rows"}, cfg)
	if !ok {
		t.Fatal("level-2 body was not rewritten")
	}
	var envelope struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(out, &envelope); err != nil {
		t.Fatalf("body: %v", err)
	}
	var decoy map[string]any
	for _, item := range envelope.Items {
		if sku, _ := item["sku"].(string); sku != "" && sku != "BM-1" {
			decoy = item
			break
		}
	}
	if decoy == nil {
		t.Fatalf("no decoy row in %s", out)
	}
	// The sample's price and stock columns are strings, so the decoy's are strings too - but a
	// non-empty one, since a blank is the value a clone reads as junk.
	for _, k := range []string{"price", "stock"} {
		v, isString := decoy[k].(string)
		if !isString {
			t.Fatalf("decoy %s %#v is not a string, but the column is", k, decoy[k])
		}
		if strings.TrimSpace(v) == "" {
			t.Fatalf("decoy %s is blank: the row would read as a zero-value row", k)
		}
	}
	// A bundle value of the right kind is used as written: it was authored for this app.
	if decoy["name"] != "Archived marine board" && decoy["name"] != "Archived timber" {
		t.Fatalf("decoy name %#v is not a bundle value", decoy["name"])
	}
	if decoy["uom"] != "box" {
		t.Fatalf("decoy uom %#v, want the bundle's box", decoy["uom"])
	}
}

func TestDecoysSkippedWhenCountMatchesLength(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	record := `{"sku":"BM-1","name":"Board","price":1.5,"stock":1,"tags":[],"uom":"ea"}`
	real := map[string]bool{"BM-1": true}
	for _, suffix := range []string{`"count":1`, `"total":1`, `"record_count":1`, `"total_count":1`} {
		body := []byte(`{"items":[` + record + `],` + suffix + `}`)
		out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: "s_counts000000000", level: 2, path: "/api/rows"}, cfg)
		if ok && len(servedRowIDs(t, out, real)) > 0 {
			t.Fatalf("%s: decoy served under a matching count: %s", suffix, out)
		}
	}
	body := []byte(`{"items":[` + record + `],"total":9999}`)
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: "s_counts000000001", level: 2, path: "/api/rows"}, cfg)
	if !ok || len(servedRowIDs(t, out, real)) != 2 {
		t.Fatalf("decoys skipped under a non-matching total: %q", out)
	}
}

func TestDecoyRowsAreNotAlwaysLast(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	record := func(i int) string {
		return fmt.Sprintf(`{"sku":"BM-%d","name":"Board","price":1.5,"stock":1,"tags":[],"uom":"ea"}`, i)
	}
	// An unsorted page: a sorted one places its decoys by id, which is a different behaviour and has
	// its own test (TestDecoyTakesItsSortedPosition).
	body := []byte(`[` + record(9) + `,` + record(1) + `,` + record(5) + `]`)
	real := map[string]bool{"BM-9": true, "BM-1": true, "BM-5": true}
	alwaysLast := true
	for i := range 16 {
		sid := fmt.Sprintf("s_pos%013d", i)
		out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/rows"}, cfg)
		if !ok {
			t.Fatalf("session %q: body not rewritten", sid)
		}
		var items []json.RawMessage
		if err := json.Unmarshal(out, &items); err != nil || len(items) != 5 {
			t.Fatalf("session %q: items %v (n=%d)", sid, err, len(items))
		}
		var got []int
		for j, raw := range items {
			var item map[string]any
			if err := json.Unmarshal(raw, &item); err != nil {
				t.Fatalf("item %d: %v", j, err)
			}
			if sku, _ := item["sku"].(string); sku != "" && !real[sku] {
				got = append(got, j)
			}
		}
		slots := g.decoyPositions(sid, 3, 2)
		want := make([]int, len(slots))
		for j, slot := range slots {
			want[j] = slot + j
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("session %q: decoys at %v, want %v (slots %v)", sid, got, want, slots)
		}
		alwaysLast = alwaysLast && got[len(got)-1] == len(items)-1
	}
	if alwaysLast {
		t.Fatal("every session's decoys were the trailing rows")
	}
}

func TestWatermarkedKeyBytesPreserved(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, StubBundle())
	body := []byte(`[{"a<b":"x","c":"y","d":"z","e":1,"f":2,"g":3}]`)
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: "s_keys0000000000", level: 0, path: "/api/rows"}, cfg)
	if !ok {
		t.Fatal("6-key record was not watermarked")
	}
	if !bytes.Contains(out, []byte(`"a<b"`)) || bytes.Contains(out, []byte(`a\u003cb`)) {
		t.Fatalf("key bytes were re-encoded: %s", out)
	}
	if !bytes.Contains(out, []byte(`"x"`)) {
		t.Fatalf("value bytes lost: %s", out)
	}
}

func TestBareAndTruncatedNumbersRejected(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, path := watermarkGateway(t, cfg, nil, StubBundle())
	info := &reqInfo{id: "s_numbers00000000", level: 0, path: "/api/rows"}
	for _, bad := range []string{`-`, `1.`, `1e`, `1e+`} {
		body := []byte(`[{"a":` + bad + `,"b":"2","c":"3","d":"4","e":"5","f":"6"}]`)
		if out, ok := g.watermarkJSON("application/json", body, info, cfg); ok || out != nil {
			t.Fatalf("number %q was accepted: %q", bad, out)
		}
	}
	if lines := readLedger(t, path); len(lines) != 0 {
		t.Fatalf("invalid numbers wrote ledger lines: %+v", lines)
	}
}

func TestWatermarkedResponseCacheHeaders(t *testing.T) {
	up := watermarkUpstream(t)
	g, _, _ := watermarkGateway(t, testConfig(up.URL), nil, StubBundle())
	rec := withCookie(g, "s_headers00000000", "http://gw/api/rows?page=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	header := rec.Header()
	if got := header.Get("Cache-Control"); got != "private" {
		t.Fatalf("Cache-Control %q, want private", got)
	}
	vary := strings.Join(header.Values("Vary"), ",")
	if !strings.Contains(vary, "Cookie") {
		t.Fatalf("Vary %q does not key on Cookie", vary)
	}
	if !strings.Contains(vary, "Accept-Encoding") {
		t.Fatalf("Vary %q lost the upstream's value", vary)
	}
	for _, name := range []string{"ETag", "Content-MD5", "Digest"} {
		if got := header.Get(name); got != "" {
			t.Fatalf("%s survived the rewrite: %q", name, got)
		}
	}
}

func TestLedgerOpenBackoff(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := newMarkLedger(filepath.Join(blocker, "ledger.jsonl"))
	l.writeOrder(ledgerMeta{}, "s1", "shape", []string{"a"})
	l.mu.Lock()
	first, f := l.retry, l.f
	l.mu.Unlock()
	if f != nil || !first.After(time.Now()) {
		t.Fatalf("failed open: file %v, retry %v", f, first)
	}
	l.writeOrder(ledgerMeta{}, "s2", "shape", []string{"a"})
	l.mu.Lock()
	again := l.retry
	l.mu.Unlock()
	if !again.Equal(first) {
		t.Fatalf("a record inside the backoff retried the open: %v -> %v", first, again)
	}
	l.mu.Lock()
	l.retry = time.Time{}
	l.mu.Unlock()
	l.writeOrder(ledgerMeta{}, "s3", "shape", []string{"a"})
	l.mu.Lock()
	moved := l.retry
	l.mu.Unlock()
	if !moved.After(first) {
		t.Fatalf("open was not retried after the backoff: %v", moved)
	}
}

func TestLedgerSeenIsBounded(t *testing.T) {
	l := newMarkLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	l.mu.Lock()
	for i := range maxLedgerSeen + 1 {
		l.rememberLocked(fmt.Sprintf("order|s%d", i))
	}
	seen, lru := len(l.seen), l.lru.Len()
	_, oldest := l.seen["order|s0"]
	newest := fmt.Sprintf("order|s%d", maxLedgerSeen)
	_, kept := l.seen[newest]
	l.mu.Unlock()
	if seen != maxLedgerSeen || lru != maxLedgerSeen {
		t.Fatalf("seen set %d/%d, want %d", seen, lru, maxLedgerSeen)
	}
	if oldest || !kept {
		t.Fatalf("eviction kept the wrong key: oldest %v, newest %v", oldest, kept)
	}
}

func TestLedgerConcurrentWritesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l := newMarkLedger(path)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 4 {
				sid := fmt.Sprintf("s%d", j)
				l.writeOrder(ledgerMeta{IP: "127.0.0.1", UA: "test", Path: "/api/rows"}, sid, "shape", []string{"a", "b"})
				l.writeMark(ledgerMeta{IP: "127.0.0.1", UA: "test", Path: "/api/rows"}, sid, "canary", "ABCDEFGH", "")
			}
		}()
	}
	wg.Wait()
	if got := len(readLedger(t, path)); got != 8 {
		t.Fatalf("ledger lines %d, want 8 (one order and one mark for each of 4 sessions)", got)
	}
}

func TestOrderCachedPerShapePerBody(t *testing.T) {
	g, _, path := watermarkGateway(t, testConfig("http://up.example"), nil, StubBundle())
	info := &reqInfo{id: "s_cache0000000000", level: 0, path: "/api/rows"}
	keys := []string{"f", "e", "d", "c", "b", "a"}
	ctx := newBodyOrders(info)
	first := g.orderFor(ctx, keys)
	if again := g.orderFor(ctx, keys); !reflect.DeepEqual(again, first) {
		t.Fatalf("order changed within a body: %v then %v", first, again)
	}
	if len(ctx.orders) != 1 {
		t.Fatalf("cached orders %d, want one per shape", len(ctx.orders))
	}
	if got := len(readLedger(t, path)); got != 1 {
		t.Fatalf("ledger lines %d, want one for one shape", got)
	}
}

// A served decoy row must be a plausible record of the response it joins: that is the v3
// contract's test for Part B. It is checked against the profile learned from the real rows, so
// the assertion is the same one a generated mark passes.
func TestServedDecoyRowPassesPlausible(t *testing.T) {
	up := watermarkUpstream(t)
	g, _, _ := watermarkGateway(t, testConfig(up.URL), nil, watermarkBundle())
	page := withCookie(g, "s_plausible000000", "http://gw/api/rows?page=1")
	if page.Code != http.StatusOK {
		t.Fatalf("page: %d", page.Code)
	}
	// Raise the session to level 2 and fetch a page that carries decoys.
	setLevel(t, g, fixedCookie(g, "s_plausible000000"), 2)
	page = withCookie(g, "s_plausible000000", "http://gw/api/rows?page=1")
	var envelope struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(page.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("body: %v", err)
	}
	real := make([]map[string]any, 0, len(envelope.Items))
	var decoys []map[string]any
	for _, item := range envelope.Items {
		if sku, _ := item["sku"].(string); strings.HasPrefix(sku, "BM-0001") {
			real = append(real, item)
			continue
		}
		decoys = append(decoys, item)
	}
	if len(real) == 0 || len(decoys) == 0 {
		t.Fatalf("body has %d real rows and %d decoys: %q", len(real), len(decoys), page.Body.String())
	}
	profile := synth.Learn(real)
	for _, decoy := range decoys {
		if err := profile.Plausible(decoy); err != nil {
			t.Fatalf("served decoy is not plausible beside its neighbours: %v\n%#v", err, decoy)
		}
	}
}

// The served id is derived deterministically from the session and the canary, so it can be
// recomputed from a ledger line alone: that is what lets a served row be attributed even when the
// ledger's own `served` value is missing or a future build changes the derivation.
func TestServedIDIsDerivedFromSessionAndCanary(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, path := watermarkGateway(t, cfg, nil, watermarkBundle())
	const sid = "s_derived00000000"
	body := []byte(`{"items":[{"sku":"AD-1","name":"Board","price":9.99,"stock":4,"tags":[],"uom":"ea"}]}`)
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/rows"}, cfg)
	if !ok {
		t.Fatal("body not rewritten")
	}
	served := ledgerServed(t, path)
	if len(served) != 2 {
		t.Fatalf("ledger served ids %v, want one per canary", served)
	}
	rows := servedRowIDs(t, out, map[string]bool{"AD-1": true})
	if len(rows) != 2 {
		t.Fatalf("body carries %d decoy rows, want 2: %q", len(rows), out)
	}
	carried := map[string]bool{rows[0]: true, rows[1]: true}
	for canary, id := range served {
		// The ledger's value is the one the body carries.
		if !carried[id] {
			t.Fatalf("ledger served %q for %s, body carries %v", id, canary, rows)
		}
		// The same session and canary derive the same id again: the row identity is a function
		// of the session, not of a stored row.
		seed, hint := g.servedSeed(sid, canary), g.servedHint(sid, canary)
		if len(seed) == 0 || hint == "" {
			t.Fatalf("no seed or hint for %s", canary)
		}
		if again := g.servedHint(sid, canary); again != hint {
			t.Fatalf("hint for %s not deterministic: %q then %q", canary, hint, again)
		}
		// Two sessions never derive the same seed, so a row is never shared.
		if string(g.servedSeed("s_other000000000", canary)) == string(seed) {
			t.Fatalf("two sessions share the seed for %s", canary)
		}
	}
}

// End to end: the rows Perimeter served are the only link a clone's data has to the session. Decode
// has no canary value and no key order to work from. One served id is a candidate - a real catalogue
// id is shaped the same - and two of them make the session a fact, which is the review's rule.
func TestDecodeAttributesFromServedRowOnly(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, ledger := watermarkGateway(t, cfg, nil, watermarkBundle())
	const sid = "s_e2e000000000000"
	body := []byte(`{"total":9999,"items":[{"sku":"AD-1","name":"Board","price":9.99,"stock":4,"tags":["x"],"uom":"ea"}]}`)
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/materials"}, cfg)
	if !ok {
		t.Fatal("body not rewritten")
	}
	rows := servedRowIDs(t, out, map[string]bool{"AD-1": true})
	if len(rows) != 2 {
		t.Fatalf("body carries %d decoy rows: %q", len(rows), out)
	}
	// A clone that keeps only the served rows' identities, as a copy of the catalogue would.
	one := `{"sku":"` + rows[0] + `","name":"Board","price":9.99}`
	got, err := tripwire.Decode(strings.NewReader(one), nil, ledger)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(got.Sessions) != 0 {
		t.Fatalf("one served id was asserted: %+v", got.Sessions)
	}
	if len(got.Candidates) != 1 || got.Candidates[0].Session != sid {
		t.Fatalf("decoded candidates = %+v, want %s", got.Candidates, sid)
	}

	// Both rows survive the copy, so two distinct served ids name the session outright.
	both := `{"items":[{"sku":"` + rows[0] + `"},{"sku":"` + rows[1] + `"}]}`
	got, err = tripwire.Decode(strings.NewReader(both), nil, ledger)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(got.Sessions) != 1 || got.Sessions[0].Session != sid {
		t.Fatalf("decoded sessions = %+v, want %s", got.Sessions, sid)
	}
	ev := strings.Join(got.Sessions[0].Evidence, " ")
	if !strings.Contains(ev, rows[0]) || !strings.Contains(ev, rows[1]) {
		t.Fatalf("evidence = %+v, want both served ids", got.Sessions[0].Evidence)
	}
}

// A page the app sorted by its id keeps its order: the decoy row goes where its own id belongs, not
// into a session-seeded slot that leaves a catalogue visibly out of order.
func TestDecoyTakesItsSortedPosition(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	record := func(sku string) string {
		return fmt.Sprintf(`{"sku":%q,"name":"Board","price":1.5,"stock":1,"tags":[],"uom":"ea"}`, sku)
	}
	body := []byte(`{"total":9999,"items":[` +
		record("AD-1000-A") + `,` + record("AD-4000-B") + `,` + record("AD-9000-C") + `]}`)
	for i := range 8 {
		sid := fmt.Sprintf("s_sorted%010d", i)
		out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/rows"}, cfg)
		if !ok {
			t.Fatalf("session %q: body not rewritten", sid)
		}
		var envelope struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(out, &envelope); err != nil || len(envelope.Items) != 5 {
			t.Fatalf("session %q: items %v (n=%d)", sid, err, len(envelope.Items))
		}
		// The ids stay in ascending order across the whole array, decoys included: that is the
		// property a reader of the page sees.
		var ids []string
		for _, item := range envelope.Items {
			sku, _ := item["sku"].(string)
			ids = append(ids, sku)
		}
		sorted := append([]string(nil), ids...)
		sort.Strings(sorted)
		if !reflect.DeepEqual(ids, sorted) {
			t.Fatalf("session %q: the sorted page came back out of order: %v", sid, ids)
		}
	}
}

// Every id on the page is used, not only the ones the learned profile kept: a decoy never duplicates
// a row that is on screen beside it, however long the page is.
func TestDecoyNeverRepeatsAPageID(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	// A page far longer than the profile's learning cap, whose ids are the shape the decoy uses.
	items := make([]string, 0, 200)
	real := make(map[string]bool, 200)
	for i := range 200 {
		sku := fmt.Sprintf("BM-%05d-A", 1000+i)
		real[sku] = true
		items = append(items, fmt.Sprintf(`{"sku":%q,"name":"Board","price":1.5,"stock":1,"tags":[],"uom":"ea"}`, sku))
	}
	body := []byte(`{"total":9999,"items":[` + strings.Join(items, ",") + `]}`)
	const sid = "s_longpage00000000"
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/rows"}, cfg)
	if !ok {
		t.Fatalf("body not rewritten")
	}
	decoys := servedRowIDs(t, out, real)
	if len(decoys) != 2 {
		t.Fatalf("page carries %d decoy rows, want 2", len(decoys))
	}
	if decoys[0] == decoys[1] {
		t.Fatalf("the two decoy rows share the id %q", decoys[0])
	}
	for _, id := range decoys {
		if real[id] {
			t.Fatalf("decoy id %q duplicates a row on the page", id)
		}
	}
}

// TestSelftestHonestFileLeavesNoEvidence: a nonced probe reads the notice to
// prove it is served, and must leave no ledger mark, no reference line and no
// canary event of its own.
func TestSelftestHonestFileLeavesNoEvidence(t *testing.T) {
	g, bus, ledgerPath := watermarkGateway(t, testConfig("http://up.example"), nil, watermarkBundle())
	ch, cancel := bus.Subscribe()
	defer cancel()

	rec := adminPost(g.Admin(), "/selftest/nonce", "")
	var minted struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil {
		t.Fatalf("decode nonce: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gw/AGENTS.md", nil)
	req.Header.Set(selftestHeader, minted.Nonce)
	probe := httptest.NewRecorder()
	g.ServeHTTP(probe, req)
	if probe.Code != http.StatusOK {
		t.Fatalf("probe status %d", probe.Code)
	}
	if strings.Contains(probe.Body.String(), "## Reference") {
		t.Fatalf("self-test probe got a reference line:\n%s", probe.Body.String())
	}
	for _, line := range readLedger(t, ledgerPath) {
		if line.Type == "mark" {
			t.Fatalf("self-test probe wrote a ledger mark: %+v", line)
		}
	}
	if got := eventsOf(ch, events.KindCanaryServed); len(got) != 0 {
		t.Fatalf("self-test probe emitted %d canary events: %+v", len(got), got)
	}
}

// TestDecoyOnlyCounterMatchesServedDecoys: marks served also counts the honest
// file reference, so the Maze number needs a decoy-only counter.
func TestDecoyOnlyCounterMatchesServedDecoys(t *testing.T) {
	honest, _, _ := watermarkGateway(t, testConfig("http://up.example"), nil, watermarkBundle())
	withCookie(honest, "s_honest00000000", "http://gw/AGENTS.md")
	clients, _ := clientsOf(t, honest, "?window=15m&all=1")
	if len(clients) != 1 {
		t.Fatalf("honest clients = %+v", clients)
	}
	if clients[0].HonestReads != 1 || clients[0].MarksServed != 1 || clients[0].DecoysServed != 0 {
		t.Fatalf("honest read counted as a decoy: %+v", clients[0])
	}

	cfg := testConfig(watermarkUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 2, RecordsPerIPDay: 1000}
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	withCookie(g, "s_trap0000000000", "http://gw/api/rows?page=1")
	withCookie(g, "s_trap0000000000", "http://gw/materials/archive-2019")
	clients, _ = clientsOf(t, g, "?window=15m&all=1")
	if len(clients) != 1 {
		t.Fatalf("decoy clients = %+v", clients)
	}
	if clients[0].DecoysServed != 1 || clients[0].MarksServed != 1 || clients[0].HonestReads != 0 {
		t.Fatalf("decoy serve counted wrong: %+v", clients[0])
	}
}
