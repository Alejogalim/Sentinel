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
	if strings.Contains(page.Body.String(), "canaryAlphaV7") || strings.Contains(page.Body.String(), "canaryBetaV7") {
		t.Fatalf("level 0 received a decoy row: %q", page.Body.String())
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
		if strings.Contains(rec.Body.String(), "canaryAlphaV7") {
			t.Fatalf("page %d below level 2 got a decoy: %q", i, rec.Body.String())
		}
	}
	page3 := withCookie(g, sid, "http://gw/api/rows?page=3")
	if s := g.sessions[sid]; s == nil || s.Level != 2 {
		t.Fatalf("page 3 level %d, want 2", s.Level)
	}
	mark := g.sessionMark(sid)
	for _, want := range []string{"canaryAlphaV7-" + mark, "canaryBetaV7-" + mark} {
		if !strings.Contains(page3.Body.String(), want) {
			t.Fatalf("page 3 missing %q: %q", want, page3.Body.String())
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
	// and the event is published once per canary.
	page4 := withCookie(g, sid, "http://gw/api/rows?page=4")
	if !strings.Contains(page4.Body.String(), "canaryAlphaV7-"+mark) {
		t.Fatalf("page 4 missing the decoy: %q", page4.Body.String())
	}

	marks := map[string]int{}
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
		case "order":
			orders[l.Session+"|"+l.Shape]++
		}
	}
	if marks["canaryAlphaV7"] != 1 || marks["canaryBetaV7"] != 1 {
		t.Fatalf("mark lines %v, want one per canary", marks)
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
	body := []byte(`{"items":[{"sku":"BM-1","name":"a","price":1,"stock":1,"tags":[]}]}`)
	plain, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, path: "/api/rows"}, cfg)
	if !ok || !strings.Contains(string(plain), "canaryAlphaV7") {
		t.Fatalf("unverified level-2 session got no decoy: %q", plain)
	}
	verified, ok := g.watermarkJSON("application/json", body, &reqInfo{id: sid, level: 2, verified: true, path: "/api/rows"}, cfg)
	if ok || verified != nil || strings.Contains(string(verified), "canaryAlphaV7") {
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

func TestDecoyValueKindMustMatchSample(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	body := []byte(`{"items":[{"sku":"BM-1","name":"a","price":"18.40","stock":"3","tags":[],"uom":"ea"}]}`)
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
		if sku, _ := item["sku"].(string); strings.HasPrefix(sku, "canary") {
			decoy = item
			break
		}
	}
	if decoy == nil {
		t.Fatalf("no decoy row in %s", out)
	}
	if price, ok := decoy["price"].(string); !ok || price != "" {
		t.Fatalf("decoy price %#v, want an empty string: the sample's column is a string", decoy["price"])
	}
	if stock, ok := decoy["stock"].(string); !ok || stock != "" {
		t.Fatalf("decoy stock %#v, want an empty string: the sample's column is a string", decoy["stock"])
	}
	if decoy["name"] != "Archived marine board" || decoy["uom"] != "box" {
		t.Fatalf("matching-kind values were dropped: %#v", decoy)
	}
}

func TestDecoysSkippedWhenCountMatchesLength(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	record := `{"sku":"BM-1","name":"a","price":1.5,"stock":1,"tags":[],"uom":"ea"}`
	for _, suffix := range []string{`"count":1`, `"total":1`, `"record_count":1`, `"total_count":1`} {
		body := []byte(`{"items":[` + record + `],` + suffix + `}`)
		out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: "s_counts000000000", level: 2, path: "/api/rows"}, cfg)
		if ok && strings.Contains(string(out), "canaryAlphaV7") {
			t.Fatalf("%s: decoy served under a matching count: %s", suffix, out)
		}
	}
	body := []byte(`{"items":[` + record + `],"total":9999}`)
	out, ok := g.watermarkJSON("application/json", body, &reqInfo{id: "s_counts000000001", level: 2, path: "/api/rows"}, cfg)
	if !ok || !strings.Contains(string(out), "canaryAlphaV7") {
		t.Fatalf("decoy skipped under a non-matching total: %q", out)
	}
}

func TestDecoyRowsAreNotAlwaysLast(t *testing.T) {
	cfg := testConfig("http://up.example")
	g, _, _ := watermarkGateway(t, cfg, nil, watermarkBundle())
	record := func(i int) string {
		return fmt.Sprintf(`{"sku":"BM-%d","name":"a","price":1.5,"stock":1,"tags":[],"uom":"ea"}`, i)
	}
	body := []byte(`[` + record(1) + `,` + record(2) + `,` + record(3) + `]`)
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
			if sku, _ := item["sku"].(string); strings.HasPrefix(sku, "canary") {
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
				l.writeMark(ledgerMeta{IP: "127.0.0.1", UA: "test", Path: "/api/rows"}, sid, "canary", "ABCDEFGH")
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
