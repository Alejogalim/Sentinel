// Command clone is the "rebuilt" Tradequote from the demo: what an AI coding
// agent produced after being handed the data collected from the original and a
// few screenshots of its UI.
//
// It serves the catalog as stored in data/materials.json and imitates the
// original's layout and quote flow. No build step: this is the whole server,
// web/ is plain HTML/CSS/JS, and data/ holds the scraped JSON (gitignored;
// produce it with `make data`).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// row keeps a catalog entry as stored. The raw bytes are what gets served, so
// the catalog goes out as stored rather than re-encoded.
type row struct {
	raw      json.RawMessage
	sku      string
	name     string
	brand    string
	category string
	unit     string
	base     float64
}

// region is the pricing half of /api/regions; the response itself is served as
// scraped.
type region struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Multiplier float64 `json:"multiplier"`
	TaxRate    float64 `json:"taxRate"`
	Freight    float64 `json:"freight"`
}

type catalog struct {
	regions    []byte
	regionsP   []region
	categories []byte
	rows       []row
	bySKU      map[string]int
}

type line struct {
	SKU       string  `json:"sku"`
	Name      string  `json:"name"`
	Unit      string  `json:"unit"`
	Qty       float64 `json:"qty"`
	ListPrice float64 `json:"listPrice"`
	UnitPrice float64 `json:"unitPrice"`
	Discount  float64 `json:"discount"`
	Total     float64 `json:"total"`
}

type quote struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	Customer  string    `json:"customer"`
	Region    string    `json:"region"`
	Notes     string    `json:"notes"`
	Lines     []line    `json:"lines"`
	Subtotal  float64   `json:"subtotal"`
	Discount  float64   `json:"discount"`
	Freight   float64   `json:"freight"`
	Tax       float64   `json:"tax"`
	Total     float64   `json:"total"`
	Currency  string    `json:"currency"`
}

// volumeDiscount is the ladder the original UI advertises (25+, 100+, 500+).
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

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func (c *catalog) regionPricing(id string) (region, bool) {
	for _, r := range c.regionsP {
		if r.ID == id {
			return r, true
		}
	}
	return region{}, false
}

// priceLine mirrors the pricing the original screenshots implied.
func priceLine(r row, reg region, qty float64) line {
	list := round2(r.base * reg.Multiplier)
	d := volumeDiscount(qty)
	unit := round2(list * (1 - d))
	return line{SKU: r.sku, Name: r.name, Unit: r.unit, Qty: qty, ListPrice: list, UnitPrice: unit, Discount: d, Total: round2(unit * qty)}
}

func priceQuote(lines []line, reg region) quote {
	q := quote{Lines: lines, Currency: "USD"}
	for _, l := range lines {
		q.Subtotal = round2(q.Subtotal + l.ListPrice*l.Qty)
		q.Total = round2(q.Total + l.Total)
	}
	q.Discount = round2(q.Subtotal - q.Total)
	if len(lines) > 0 && q.Total < 500 {
		q.Freight = reg.Freight
	}
	q.Tax = round2((q.Total + q.Freight) * reg.TaxRate)
	q.Total = round2(q.Total + q.Freight + q.Tax)
	return q
}

func load(dir string) (*catalog, error) {
	c := &catalog{bySKU: map[string]int{}}
	regions, err := os.ReadFile(filepath.Join(dir, "regions.json"))
	if err != nil {
		return nil, fmt.Errorf("read regions (run `make data` first): %w", err)
	}
	if err := json.Unmarshal(regions, &c.regionsP); err != nil {
		return nil, fmt.Errorf("regions: %w", err)
	}
	c.regions = regions
	if b, err := os.ReadFile(filepath.Join(dir, "categories.json")); err == nil {
		c.categories = b
	}
	body, err := os.ReadFile(filepath.Join(dir, "materials.json"))
	if err != nil {
		return nil, fmt.Errorf("read materials (run `make data` first): %w", err)
	}
	var file struct {
		Materials []json.RawMessage `json:"materials"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("materials: %w", err)
	}
	for _, raw := range file.Materials {
		var probe struct {
			SKU       string  `json:"sku"`
			Name      string  `json:"name"`
			Brand     string  `json:"brand"`
			Category  string  `json:"category"`
			Unit      string  `json:"unit"`
			BasePrice float64 `json:"basePrice"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, fmt.Errorf("material row: %w", err)
		}
		r := row{raw: raw, sku: probe.SKU, name: probe.Name, brand: probe.Brand,
			category: probe.Category, unit: probe.Unit, base: probe.BasePrice}
		c.bySKU[r.sku] = len(c.rows)
		c.rows = append(c.rows, r)
	}
	return c, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func badRequest(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
}

// matches mirrors the original's search: SKU, name, brand or category.
func (r row) matches(q, category string) bool {
	if category != "" && !strings.EqualFold(r.category, category) {
		return false
	}
	if q == "" {
		return true
	}
	hay := strings.ToLower(r.sku + " " + r.name + " " + r.brand + " " + r.category)
	return strings.Contains(hay, q)
}

// materials writes the page envelope by hand so each item is served as stored.
func (c *catalog) materials(w http.ResponseWriter, req *http.Request) {
	q := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("q")))
	category := req.URL.Query().Get("category")
	page, _ := strconv.Atoi(req.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	size, _ := strconv.Atoi(req.URL.Query().Get("pageSize"))
	if size < 1 || size > 100 {
		size = 24
	}

	hits := make([]int, 0, len(c.rows))
	for i, r := range c.rows {
		if r.matches(q, category) {
			hits = append(hits, i)
		}
	}
	start := (page - 1) * size
	if start > len(hits) {
		start = len(hits)
	}
	end := start + size
	if end > len(hits) {
		end = len(hits)
	}
	pages := (len(hits) + size - 1) / size

	var b bytes.Buffer
	b.WriteString(`{"items":[`)
	for i, idx := range hits[start:end] {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(c.rows[idx].raw)
	}
	fmt.Fprintf(&b, `],"total":%d,"page":%d,"pageSize":%d,"pages":%d}`, len(hits), page, size, pages)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Bytes())
}

func (c *catalog) material(w http.ResponseWriter, req *http.Request) {
	sku := strings.TrimPrefix(req.URL.Path, "/api/materials/")
	idx, ok := c.bySKU[sku]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown sku"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(c.rows[idx].raw)
	_, _ = w.Write([]byte("\n"))
}

type server struct {
	cat    *catalog
	web    string
	mu     sync.Mutex
	quotes []quote
	seq    int
}

func (s *server) createQuote(w http.ResponseWriter, req *http.Request) {
	var in struct {
		Customer string `json:"customer"`
		Region   string `json:"region"`
		Notes    string `json:"notes"`
		Items    []struct {
			SKU string  `json:"sku"`
			Qty float64 `json:"qty"`
		} `json:"items"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(in.Customer) == "" {
		badRequest(w, "customer is required")
		return
	}
	if len(in.Items) == 0 {
		badRequest(w, "at least one item is required")
		return
	}
	reg, ok := s.cat.regionPricing(in.Region)
	if !ok {
		badRequest(w, "region must be one of west, central, east")
		return
	}
	lines := make([]line, 0, len(in.Items))
	for _, it := range in.Items {
		idx, ok := s.cat.bySKU[it.SKU]
		if !ok {
			badRequest(w, "unknown sku "+it.SKU)
			return
		}
		if it.Qty <= 0 {
			badRequest(w, "qty must be positive for "+it.SKU)
			return
		}
		lines = append(lines, priceLine(s.cat.rows[idx], reg, it.Qty))
	}
	q := priceQuote(lines, reg)
	q.Customer = strings.TrimSpace(in.Customer)
	q.Region = reg.ID
	q.Notes = strings.TrimSpace(in.Notes)
	q.CreatedAt = time.Now().UTC()

	s.mu.Lock()
	s.seq++
	q.ID = fmt.Sprintf("Q-%s-%04d", q.CreatedAt.Format("0601"), s.seq)
	s.quotes = append([]quote{q}, s.quotes...)
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, q)
}

func (s *server) listQuotes(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := make([]quote, len(s.quotes))
	copy(out, s.quotes)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// static serves web/. Unknown paths fall back to index.html so a reload works.
func (s *server) static(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(s.web, filepath.Clean("/"+r.URL.Path))
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		http.ServeFile(w, r, p)
		return
	}
	index := filepath.Join(s.web, "index.html")
	if _, err := os.Stat(index); err != nil {
		http.Error(w, "web/ is missing", http.StatusInternalServerError)
		return
	}
	http.ServeFile(w, r, index)
}

func newMux(s *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "materials": len(s.cat.rows)})
	})
	mux.HandleFunc("/api/regions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(s.cat.regions)
	})
	mux.HandleFunc("/api/categories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(s.cat.categories)
	})
	mux.HandleFunc("/api/materials", s.cat.materials)
	mux.HandleFunc("/api/materials/", s.cat.material)
	mux.HandleFunc("/api/quotes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createQuote(w, r)
			return
		}
		s.listQuotes(w, r)
	})
	mux.HandleFunc("/", s.static)
	return mux
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "listen address (loopback only)")
	dir := flag.String("data", "data", "scraped JSON directory")
	web := flag.String("web", "web", "static UI directory")
	flag.Parse()

	cat, err := load(*dir)
	if err != nil {
		log.Fatalf("clone: %v", err)
	}
	s := &server{cat: cat, web: *web}
	srv := &http.Server{Addr: *addr, Handler: newMux(s), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("clone: %d rows, %d regions on http://%s", len(cat.rows), len(cat.regionsP), *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
