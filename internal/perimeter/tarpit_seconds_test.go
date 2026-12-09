package perimeter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// tarpitSecondsFromAdmin reads tarpit_seconds from the admin /sessions answer.
func tarpitSecondsFromAdmin(t *testing.T, g *Gateway) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:7701/sessions", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	g.Admin().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/sessions status %d", rec.Code)
	}
	var out struct {
		TarpitSeconds float64 `json:"tarpit_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode /sessions: %v", err)
	}
	return out.TarpitSeconds
}

// levelThreeGateway escalates one session to level 3 and returns its cookie. The tarpit
// delay is the caller's to set.
func levelThreeGateway(t *testing.T) (*Gateway, *http.Cookie) {
	t.Helper()
	up := testUpstream(t)
	g := testGateway(t, testConfig(up.URL), &Model{B: 5})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for range 5 {
		doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	}
	if s := onlySession(t, g); s.Level != 3 {
		t.Fatalf("level %d, want 3", s.Level)
	}
	return g, cookie
}

func TestTarpitSecondsCountsHeldRequests(t *testing.T) {
	g, cookie := levelThreeGateway(t)
	g.tarpitDelay = 50 * time.Millisecond

	if v := tarpitSecondsFromAdmin(t, g); v != 0 {
		t.Fatalf("tarpit_seconds %v before any tarpit, want 0", v)
	}
	for _, page := range []string{"9", "10"} {
		if rec := doAs(g, cookie, "GET", "http://gw/api/materials?page="+page); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("page %s status %d, want 429", page, rec.Code)
		}
	}

	v := tarpitSecondsFromAdmin(t, g)
	if v < 0.1 {
		t.Fatalf("tarpit_seconds %v after two 50 ms holds, want >= 0.1", v)
	}
	t.Logf("MEASURE: tarpit seconds after 2 held requests: %.1f", v)
}

func TestTarpitSecondsCancelCountedOnce(t *testing.T) {
	g, cookie := levelThreeGateway(t)
	g.tarpitDelay = time.Minute // only the client's cancel ends this hold

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	req := browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=9", nil).WithContext(ctx))
	req.AddCookie(cookie)
	g.ServeHTTP(httptest.NewRecorder(), req)

	g.mu.Lock()
	held := g.tarpitHeld
	g.mu.Unlock()
	// Counted once, and only for the time actually held: at least the 50 ms before the
	// cancel, and nowhere near the minute the delay would have taken.
	if held < 50*time.Millisecond || held > 10*time.Second {
		t.Fatalf("held %v for a request cancelled after 50 ms, want about 50 ms", held)
	}
}
