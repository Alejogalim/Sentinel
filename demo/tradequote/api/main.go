// Command tradequote serves the Tradequote demo app: the JSON API on
// 127.0.0.1:8080 and the built React app from web/dist on the same origin, so
// Perimeter can proxy it unchanged (localhost:8000 -> localhost:8080).
//
// It binds loopback only: the API has no auth, so exposing it on the LAN would
// let anyone call it directly and skip Perimeter. Pass -addr to override.
//
// Pricing deliberately runs here and again in the frontend bundle
// (web/src/lib/pricing.ts). That duplication is the leak Dragnet is meant to
// find; do not "fix" it.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Region struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Multiplier float64 `json:"multiplier"`
	TaxRate    float64 `json:"taxRate"`
	Freight    float64 `json:"freight"`
}

type Material struct {
	SKU       string  `json:"sku"`
	Name      string  `json:"name"`
	Brand     string  `json:"brand"`
	Category  string  `json:"category"`
	Unit      string  `json:"unit"`
	BasePrice float64 `json:"basePrice"`
	Stock     int     `json:"stock"`
	LeadDays  int     `json:"leadDays"`
}

type Catalog struct {
	Generated string     `json:"generated"`
	Currency  string     `json:"currency"`
	Regions   []Region   `json:"regions"`
	Materials []Material `json:"materials"`
}

type QuoteItem struct {
	SKU string  `json:"sku"`
	Qty float64 `json:"qty"`
}

type QuoteRequest struct {
	Customer string      `json:"customer"`
	Region   string      `json:"region"`
	Notes    string      `json:"notes"`
	Items    []QuoteItem `json:"items"`
}

type Line struct {
	SKU       string  `json:"sku"`
	Name      string  `json:"name"`
	Unit      string  `json:"unit"`
	Qty       float64 `json:"qty"`
	ListPrice float64 `json:"listPrice"`
	UnitPrice float64 `json:"unitPrice"`
	Discount  float64 `json:"discount"`
	Total     float64 `json:"total"`
}

type Quote struct {
	ID        string    `json:"id"`
	Owner     string    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	Customer  string    `json:"customer"`
	Region    string    `json:"region"`
	Notes     string    `json:"notes"`
	Lines     []Line    `json:"lines"`
	Subtotal  float64   `json:"subtotal"`
	Discount  float64   `json:"discount"`
	Freight   float64   `json:"freight"`
	Tax       float64   `json:"tax"`
	Total     float64   `json:"total"`
	Currency  string    `json:"currency"`
}

// Volume discount ladder. Mirrored in web/src/lib/pricing.ts.
func volumeDiscount(qty float64) float64 {
	switch {
	case qty >= 500:
		return 0.07
	case qty >= 100:
		return 0.04
	case qty >= 25:
		return 0.015
	default:
		return 0
	}
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

// priceLine is the server-side pricing engine.
func priceLine(m Material, r Region, qty float64) Line {
	list := round2(m.BasePrice * r.Multiplier)
	d := volumeDiscount(qty)
	unit := round2(list * (1 - d))
	return Line{
		SKU:       m.SKU,
		Name:      m.Name,
		Unit:      m.Unit,
		Qty:       qty,
		ListPrice: list,
		UnitPrice: unit,
		Discount:  d,
		Total:     round2(unit * qty),
	}
}

func priceQuote(lines []Line, r Region) Quote {
	q := Quote{Lines: lines, Currency: "USD"}
	for _, l := range lines {
		q.Subtotal = round2(q.Subtotal + l.ListPrice*l.Qty)
		q.Total = round2(q.Total + l.Total)
	}
	q.Discount = round2(q.Subtotal - q.Total)
	if len(lines) > 0 && q.Total < 500 {
		q.Freight = r.Freight
	}
	q.Tax = round2((q.Total + q.Freight) * r.TaxRate)
	q.Total = round2(q.Total + q.Freight + q.Tax)
	return q
}

type server struct {
	catalog  Catalog
	bySKU    map[string]Material
	quotesMu sync.Mutex
	quotes   []Quote
	seq      int
	web      string
	// vouch is the verified-client tier. It is nil only when the WebAuthn
	// config itself is unusable; every route that needs it degrades to "not
	// verified" instead of failing the whole server.
	vouch *vouchService
}

// newServer builds the demo server. It is separate from main so tests can drive
// the real handler set with a small catalogue.
func newServer(cat Catalog, web string) *server {
	s := &server{
		catalog: cat,
		bySKU:   make(map[string]Material, len(cat.Materials)),
		web:     web,
	}
	for _, m := range cat.Materials {
		s.bySKU[strings.ToUpper(m.SKU)] = m
	}
	if v, err := newVouchService(); err != nil {
		log.Printf("tradequote: vouch disabled: %v", err)
	} else {
		s.vouch = v
	}
	return s
}

const ownerCookie = "tq_owner"

// validOwner reports whether v is one of our 128-bit hex owner tokens.
func validOwner(v string) bool {
	if len(v) != 32 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// ownerFrom returns the caller's owner token, or "" when it has none.
func ownerFrom(r *http.Request) string {
	if c, err := r.Cookie(ownerCookie); err == nil && validOwner(c.Value) {
		return c.Value
	}
	return ""
}

func (s *server) region(id string) (Region, bool) {
	for _, r := range s.catalog.Regions {
		if r.ID == id {
			return r, true
		}
	}
	return Region{}, false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func badRequest(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
}

func (s *server) handleRegions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.catalog.Regions)
}

func (s *server) handleMaterials(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	category := r.URL.Query().Get("category")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if size < 1 || size > 100 {
		size = 24
	}

	matches := make([]Material, 0, 64)
	for _, m := range s.catalog.Materials {
		if category != "" && !strings.EqualFold(m.Category, category) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(m.SKU + " " + m.Name + " " + m.Brand + " " + m.Category)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		matches = append(matches, m)
	}

	start := (page - 1) * size
	if start > len(matches) {
		start = len(matches)
	}
	end := start + size
	if end > len(matches) {
		end = len(matches)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":    matches[start:end],
		"total":    len(matches),
		"page":     page,
		"pageSize": size,
		"pages":    (len(matches) + size - 1) / size,
	})
}

func (s *server) handleMaterial(w http.ResponseWriter, r *http.Request) {
	sku := strings.TrimPrefix(r.URL.Path, "/api/materials/")
	m, ok := s.bySKU[strings.ToUpper(sku)]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown sku"})
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *server) handleCreateQuote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req QuoteRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Customer) == "" {
		badRequest(w, "customer is required")
		return
	}
	if len(req.Items) == 0 {
		badRequest(w, "at least one item is required")
		return
	}
	reg, ok := s.region(req.Region)
	if !ok {
		badRequest(w, "region must be one of west, central, east")
		return
	}

	lines := make([]Line, 0, len(req.Items))
	for _, it := range req.Items {
		if it.Qty <= 0 {
			badRequest(w, "qty must be positive for "+it.SKU)
			return
		}
		m, ok := s.bySKU[strings.ToUpper(it.SKU)]
		if !ok {
			badRequest(w, "unknown sku "+it.SKU)
			return
		}
		lines = append(lines, priceLine(m, reg, it.Qty))
	}

	quote := priceQuote(lines, reg)
	quote.Customer = strings.TrimSpace(req.Customer)
	quote.Region = reg.ID
	quote.Notes = strings.TrimSpace(req.Notes)
	quote.CreatedAt = time.Now().UTC()
	quote.Owner = ownerFrom(r)
	if quote.Owner == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not mint owner token"})
			return
		}
		quote.Owner = hex.EncodeToString(b)
		http.SetCookie(w, &http.Cookie{
			Name:     ownerCookie,
			Value:    quote.Owner,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}

	s.quotesMu.Lock()
	s.seq++
	quote.ID = fmt.Sprintf("Q-%s-%04d", quote.CreatedAt.Format("0601"), s.seq)
	s.quotes = append([]Quote{quote}, s.quotes...)
	s.quotesMu.Unlock()

	writeJSON(w, http.StatusCreated, quote)
}

func (s *server) handleQuotes(w http.ResponseWriter, r *http.Request) {
	owner := ownerFrom(r)
	s.quotesMu.Lock()
	out := make([]Quote, 0, len(s.quotes))
	for _, q := range s.quotes {
		if owner != "" && q.Owner == owner {
			out = append(out, q)
		}
	}
	s.quotesMu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *server) handleQuote(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/quotes/")
	owner := ownerFrom(r)
	s.quotesMu.Lock()
	defer s.quotesMu.Unlock()
	for _, q := range s.quotes {
		if q.ID == id && owner != "" && q.Owner == owner {
			writeJSON(w, http.StatusOK, q)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown quote"})
}

// devOrigins is the Vite dev server, the only page allowed to call this API
// cross-origin. The built UI is served from this origin, so it never needs CORS;
// anything else (another local page, a site that resolves to loopback) gets no
// grant.
var devOrigins = map[string]bool{
	"http://localhost:5175": true,
	"http://127.0.0.1:5175": true,
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); devOrigins[o] {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) static(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.Clean("/"+r.URL.Path))
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			fs.ServeHTTP(w, r)
			return
		}
		// SPA fallback.
		index := filepath.Join(dir, "index.html")
		if _, err := os.Stat(index); err != nil {
			http.Error(w, "web/dist not built yet — run: npm --prefix web run build", http.StatusServiceUnavailable)
			return
		}
		http.ServeFile(w, r, index)
	})
}

func loadCatalog(path string) (Catalog, error) {
	candidates := []string{
		path,
		"seed/materials.json",
		"../seed/materials.json",
		"../../seed/materials.json",
	}
	var lastErr error
	for _, c := range candidates {
		if c == "" {
			continue
		}
		b, err := os.ReadFile(c)
		if err != nil {
			lastErr = err
			continue
		}
		var cat Catalog
		if err := json.Unmarshal(b, &cat); err != nil {
			return Catalog{}, fmt.Errorf("%s: %w", c, err)
		}
		if len(cat.Materials) == 0 {
			return Catalog{}, errors.New(c + ": no materials")
		}
		log.Printf("tradequote: loaded %d materials from %s", len(cat.Materials), c)
		return cat, nil
	}
	return Catalog{}, lastErr
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address (loopback only unless you opt in)")
	seed := flag.String("seed", "", "path to materials.json")
	web := flag.String("web", "web/dist", "built frontend directory")
	flag.Parse()

	cat, err := loadCatalog(*seed)
	if err != nil {
		log.Fatalf("tradequote: cannot load catalog: %v", err)
	}
	s := newServer(cat, *web)
	mux := newMux(s)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           cors(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("tradequote: listening on %s (%d materials, %d categories)", *addr, len(cat.Materials), len(sortedCategories(cat)))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// sortedCategories is both the /api/categories body and the startup count.
func sortedCategories(cat Catalog) []string {
	seen := map[string]bool{}
	for _, m := range cat.Materials {
		seen[m.Category] = true
	}
	names := make([]string, 0, len(seen))
	for c := range seen {
		names = append(names, c)
	}
	sort.Strings(names)
	return names
}

// newMux is the whole route table, kept out of main so the tests exercise the
// same paths, patterns and fallbacks the demo serves.
func newMux(s *server) *http.ServeMux {
	cat := s.catalog
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "materials": len(cat.Materials)})
	})
	mux.HandleFunc("/api/regions", s.handleRegions)
	mux.HandleFunc("/api/categories", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, sortedCategories(cat))
	})
	mux.HandleFunc("/api/materials", s.handleMaterials)
	mux.HandleFunc("/api/materials/", s.handleMaterial)
	// Registered beside the catalogue prefix on purpose: "export" is now the
	// verified-tier endpoint, and Go's mux prefers the more specific pattern.
	mux.HandleFunc("/api/materials/export", s.handleMaterialsExport)
	mux.HandleFunc("/api/quotes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.handleCreateQuote(w, r)
			return
		}
		s.handleQuotes(w, r)
	})
	mux.HandleFunc("/api/quotes/", s.handleQuote)

	// Vouch: passkey enrolment, sign-in and the cookie-backed session check.
	mux.HandleFunc("/api/vouch/register/begin", s.handleVouchRegisterBegin)
	mux.HandleFunc("/api/vouch/register/finish", s.handleVouchRegisterFinish)
	mux.HandleFunc("/api/vouch/login/begin", s.handleVouchLoginBegin)
	mux.HandleFunc("/api/vouch/login/finish", s.handleVouchLoginFinish)
	mux.HandleFunc("/api/vouch/status", s.handleVouchStatus)
	mux.HandleFunc("/api/vouch/logout", s.handleVouchLogout)

	mux.Handle("/", s.static(s.web))
	return mux
}
