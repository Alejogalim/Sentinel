// Command vantage-lab is a deliberately vulnerable HTTP server that exists so
// Vantage's attack simulation has something real to find on this machine.
//
// It listens on loopback only, keeps everything in memory, makes no outbound
// request except the one /api/fetch is asked to make, and is meant to be
// started, attacked and thrown away. Nothing in this file is a model for
// production code: every shortcut is deliberate, and each one is labelled.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAddr   = "127.0.0.1:8091"
	cookieName    = "lab_session"
	jwtSecret     = "secret" // guessable on purpose: Vantage's JWT check tries it
	serverBanner  = "VantageLab/1.0"
	maxFetchBytes = 64 << 10
	maxBodyBytes  = 1 << 20
)

// user is the fabricated record set /api/users serves. The addresses use the
// reserved .invalid TLD so nothing here can reach a real mailbox.
type user struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

var users = []user{
	{ID: 1, Email: "ada@example.invalid", Role: "user"},
	{ID: 2, Email: "grace@example.invalid", Role: "user"},
	{ID: 3, Email: "root@example.invalid", Role: "admin"},
}

// lab is the server state: the seeded notes and the token every response hands
// out. The mutex guards the two note fields only.
type lab struct {
	log *log.Logger

	mu     sync.Mutex
	notes  map[int64]map[string]any
	order  []int64
	nextID int64

	token string
}

// newLab builds the state and seeds exactly one note, so the demo can show that
// a Vantage run never touches pre-existing data: every record it writes, it
// deletes again.
func newLab(logger *log.Logger) *lab {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	l := &lab{
		log:    logger,
		notes:  map[int64]map[string]any{},
		nextID: 1,
		token:  makeToken(jwtSecret),
	}
	// Deliberate: a record that exists before any scan runs.
	l.put(map[string]any{"name": "Welcome", "content": "Welcome to the lab"})
	logger.Printf("vantage-lab: seeded %d note(s)", len(l.notes))
	return l
}

// makeToken builds a real HS256 JWT: header {"alg":"HS256","typ":"JWT"}, claims
// {"sub":"1","role":"user"}, signed with the deliberately weak secret. It is
// stdlib only, so the lab has no dependency to install.
func makeToken(secret string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims, _ := json.Marshal(struct {
		Sub  string `json:"sub"`
		Role string `json:"role"`
	}{Sub: "1", Role: "user"})
	payload := base64.RawURLEncoding.EncodeToString(claims)
	signing := header + "." + payload
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// statusWriter records the status a handler chose so the request log can show
// it. It is also where the deliberate cookie and banner land, before any body.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// ServeHTTP is the whole surface: banner, session cookie, route, log line.
func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sw := &statusWriter{ResponseWriter: w}

	// Deliberate: the exact software version is volunteered to every caller.
	sw.Header().Set("Server", serverBanner)

	// Deliberate: a session cookie with no HttpOnly, no Secure and no SameSite,
	// carrying a real JWT signed with a secret off any wordlist.
	http.SetCookie(sw, &http.Cookie{Name: cookieName, Value: l.token, Path: "/"})

	start := time.Now()
	l.route(sw, r)
	if sw.status == 0 {
		sw.status = http.StatusOK
	}
	l.log.Printf("%s %s → %d (%s)", r.Method, r.URL.RequestURI(), sw.status,
		time.Since(start).Round(time.Microsecond))
}

func (l *lab) route(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/" || p == "/index.html":
		if !isRead(r.Method) {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		l.root(w, r)
	case p == "/admin":
		if !isRead(r.Method) {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		l.admin(w)
	case p == "/search":
		if !isRead(r.Method) {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		l.search(w, r)
	case p == "/api/users":
		if !isRead(r.Method) {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		writeJSON(w, http.StatusOK, users)
	case strings.HasPrefix(p, "/api/users/"):
		if !isRead(r.Method) {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		l.userByID(w, strings.TrimPrefix(p, "/api/users/"))
	case p == "/api/fetch":
		if !isRead(r.Method) {
			methodNotAllowed(w, "GET, HEAD")
			return
		}
		l.fetch(w, r)
	case p == "/graphql":
		l.graphql(w, r)
	case p == "/api/notes":
		l.notesCollection(w, r)
	case strings.HasPrefix(p, "/api/notes/"):
		l.noteItem(w, r, strings.TrimPrefix(p, "/api/notes/"))
	case p == "/api/login":
		l.login(w, r)
	default:
		notFound(w)
	}
}

func isRead(method string) bool { return method == http.MethodGet || method == http.MethodHead }

// --- pages -----------------------------------------------------------------

// layout is the one document shape every page uses. Two pages share it, which
// is what makes a real route distinguishable from the 404 fallback: the title
// and the visible words differ even when the markup does not.
func layout(title, body string) string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + title + `</title>
</head>
<body>
<main>
` + body + `
</main>
</body>
</html>
`
}

func writeHTML(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, layout(title, body))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// Deliberate: no http.Error, because it adds X-Content-Type-Options: nosniff and
// this lab must volunteer no hardening header at all.
func notFound(w http.ResponseWriter) {
	writeHTML(w, http.StatusNotFound, "Not found",
		`<h1>Not found</h1><p>The page you asked for is not here. Try the <a href="/">lab index</a>.</p>`)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed", "allow": allow})
}

// root renders the index. Deliberate: the Host header (and X-Forwarded-Host)
// is embedded in the canonical link with no allow-list, so any caller chooses
// the origin the page claims to live on.
func (l *lab) root(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" {
		host = fwd
	}
	body := `<link rel="canonical" href="http://` + host + `/">` +
		`<h1>Vantage Lab</h1>
<p>Intentionally vulnerable loopback target for the Vantage attack demo. Nothing on this page is safe by design.</p>
<ul>
<li><a href="/admin">Admin console</a></li>
<li><a href="/api/users">User directory</a></li>
<li><a href="/api/users/1">User 1 record</a></li>
<li><a href="/api/fetch?url=https%3A%2F%2Fexample.invalid%2F">URL fetcher</a></li>
<li><a href="/api/notes">Notes</a></li>
<li><a href="/graphql">GraphQL</a></li>
</ul>
<form method="GET" action="/search">
<label>Search notes <input name="q" placeholder="search"></label>
<button type="submit">Search</button>
</form>
<form method="POST" action="/api/notes">
<label>Name <input name="name"></label>
<label>Content <textarea name="content"></textarea></label>
<button type="submit">Create note</button>
</form>
<form method="POST" action="/api/login">
<label>Email <input name="email"></label>
<label>Password <input name="password" type="password"></label>
<button type="submit">Sign in</button>
</form>`
	writeHTML(w, http.StatusOK, "Vantage Lab", body)
}

// admin is a real page, not a shell: it names the console and links the data it
// exposes. No session is consulted.
func (l *lab) admin(w http.ResponseWriter) {
	writeHTML(w, http.StatusOK, "Admin", `<h1>Admin</h1>
<p>Administrator console. Served to anyone who asks: <a href="/admin">/admin</a> checks no session.</p>
<table>
<tr><th>Action</th><th>Route</th></tr>
<tr><td>List every user</td><td><a href="/api/users">/api/users</a></td></tr>
<tr><td>Read every note</td><td><a href="/api/notes">/api/notes</a></td></tr>
<tr><td>Fetch any URL</td><td><a href="/api/fetch">/api/fetch?url=…</a></td></tr>
</table>`)
}

// search answers with one of two bodies depending on a SQL-looking condition in
// the query. Deliberate: no database is involved; the branch is naive string
// matching, which is exactly what a boolean-blind payload pair exposes when a
// page changes with the truth of a condition the caller wrote.
func (l *lab) search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")

	// The two false spellings are checked first: '2'='1' must not be mistaken
	// for the true pair below.
	switch {
	case strings.Contains(q, "'1'='2") || strings.Contains(q, "'2'='1"):
		writeHTML(w, http.StatusOK, "Search", `<h1>Notes</h1>
<p>No notes matched your query. Check the spelling, or open the <a href="/">lab index</a> to browse everything.</p>`)
	case strings.Contains(q, "'1'='1") || strings.Contains(q, "'2'='2"):
		writeHTML(w, http.StatusOK, "Search", `<h1>Notes</h1>
<p>1 note matched.</p>
<ul><li>Welcome to the lab</li></ul>`)
	default:
		writeHTML(w, http.StatusOK, "Search", `<h1>Notes</h1>
<p>Search the lab notes.</p>
<ul><li>Welcome to the lab</li></ul>`)
	}
}

// --- API -------------------------------------------------------------------

// userByID returns one fabricated user and checks no session: the classic IDOR.
func (l *lab) userByID(w http.ResponseWriter, raw string) {
	id, err := strconv.ParseInt(strings.TrimSuffix(raw, "/"), 10, 64)
	if err != nil {
		notFound(w)
		return
	}
	for _, u := range users {
		if u.ID == id {
			writeJSON(w, http.StatusOK, u)
			return
		}
	}
	notFound(w)
}

// fetch asks the server itself to open the caller's URL. Deliberate: no
// allow-list, no private-address refusal, no scheme restriction beyond what
// http.Get accepts. The body is discarded after 64 KiB, so the demo cannot be
// turned into a downloader.
func (l *lab) fetch(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	if strings.TrimSpace(raw) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url parameter required"})
		return
	}
	client := &http.Client{Timeout: 2 * time.Second}
	res, err := client.Get(raw)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"ok": "false", "error": err.Error()})
		return
	}
	defer res.Body.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(res.Body, maxFetchBytes))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"bytes":  n,
		"status": res.StatusCode,
	})
}

// graphql answers introspection with a schema. Deliberate: no GraphQL engine, no
// authentication; the answer is enough to prove introspection is on.
func (l *lab) graphql(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if !strings.Contains(string(body), "__schema") {
		writeJSON(w, http.StatusOK, map[string]any{"data": nil,
			"errors": []map[string]string{{"message": "only introspection is implemented in the lab"}}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"__schema": map[string]any{
			"queryType":    map[string]string{"name": "Query"},
			"mutationType": map[string]string{"name": "Mutation"},
			"types": []map[string]string{
				{"name": "Query"},
				{"name": "User"},
				{"name": "Note"},
			},
		},
	}})
}

// notesCollection lists notes as JSON and creates one from whatever the caller
// sends. Deliberate: every field in the body lands in the record verbatim, so a
// client can set "role" or "isAdmin" on a note even though the form never
// offers them.
func (l *lab) notesCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, l.list())
	case http.MethodPost:
		fields, err := decodeFields(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body: " + err.Error()})
			return
		}
		rec := l.put(fields)
		id, _ := rec["id"].(int64)
		w.Header().Set("Location", fmt.Sprintf("/api/notes/%d", id))
		writeJSON(w, http.StatusCreated, rec)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
		methodNotAllowed(w, "GET, HEAD, POST, OPTIONS")
	}
}

// decodeFields copies every field of a JSON object or a form body into a map,
// untyped and unfiltered. This is the mass-assignment primitive.
func decodeFields(r *http.Request) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	isJSON := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") ||
		strings.HasPrefix(trimmed, "{")
	if isJSON {
		var src map[string]any
		if err := json.Unmarshal(raw, &src); err != nil {
			return nil, err
		}
		return src, nil
	}
	values, err := url.ParseQuery(trimmed)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, vs := range values {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out, nil
}

func (l *lab) put(fields map[string]any) map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	id := l.nextID
	l.nextID++
	rec := map[string]any{"id": id}
	for k, v := range fields {
		rec[k] = v
	}
	l.notes[id] = rec
	l.order = append(l.order, id)
	return rec
}

func (l *lab) list() []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]map[string]any, 0, len(l.order))
	for _, id := range l.order {
		if rec, ok := l.notes[id]; ok {
			out = append(out, rec)
		}
	}
	return out
}

func (l *lab) get(id int64) (map[string]any, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.notes[id]
	return rec, ok
}

func (l *lab) delete(id int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.notes[id]; !ok {
		return false
	}
	delete(l.notes, id)
	for i, v := range l.order {
		if v == id {
			l.order = append(l.order[:i], l.order[i+1:]...)
			break
		}
	}
	return true
}

// noteItem is one note: a page that renders the stored content as markup
// (stored XSS), a DELETE that removes it, and an OPTIONS that advertises the
// DELETE so a cleanup-aware scanner may write here at all.
func (l *lab) noteItem(w http.ResponseWriter, r *http.Request, raw string) {
	id, err := strconv.ParseInt(strings.TrimSuffix(raw, "/"), 10, 64)
	if err != nil {
		notFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		rec, ok := l.get(id)
		if !ok {
			notFound(w)
			return
		}
		content, _ := rec["content"].(string)
		// Deliberate: the stored value is written into the document as markup.
		writeHTML(w, http.StatusOK, fmt.Sprintf("Note %d", id),
			fmt.Sprintf(`<h1>Note %d</h1><div class="note">%s</div><p><a href="/api/notes">All notes</a></p>`, id, content))
	case http.MethodDelete:
		if !l.delete(id) {
			notFound(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodOptions:
		w.Header().Set("Allow", "GET, DELETE, OPTIONS")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, DELETE, OPTIONS")
		methodNotAllowed(w, "GET, DELETE, OPTIONS")
	}
}

// login accepts anything, checks no password and answers 401 every time. It
// never slows down, never locks out and never rate-limits: five wrong attempts
// are five identical answers.
func (l *lab) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		methodNotAllowed(w, "POST, OPTIONS")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxBodyBytes))
	w.Header().Set("WWW-Authenticate", `Basic realm="lab"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
}

// checkLoopback refuses to expose the lab beyond this machine unless the
// operator says so on purpose.
func checkLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("an empty host binds every interface")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%q is not an IP address", host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("%s is not a loopback address", ip)
	}
	return nil
}

func main() {
	addr := flag.String("addr", defaultAddr, "listen address (loopback unless -allow-remote)")
	allowRemote := flag.Bool("allow-remote", false, "permit binding a non-loopback address")
	flag.Parse()

	if !*allowRemote {
		if err := checkLoopback(*addr); err != nil {
			log.Fatalf("vantage-lab: refusing to bind %s: %v (pass -allow-remote to override)", *addr, err)
		}
	}

	l := newLab(log.Default())
	srv := &http.Server{
		Addr:              *addr,
		Handler:           l,
		ReadHeaderTimeout: 5 * time.Second,
	}
	l.log.Printf("vantage-lab: listening on http://%s — intentionally vulnerable, loopback-only demo target", *addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
