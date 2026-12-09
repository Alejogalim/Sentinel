package perimeter

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

const (
	// upstreamCheckEvery is how often the app behind the gateway is probed.
	upstreamCheckEvery = 10 * time.Second
	// upstreamDownAfter is how long the upstream must stay unreachable before it
	// counts as down: a restart or a slow deploy must not page anyone.
	upstreamDownAfter = 60 * time.Second
	// upstreamProbeTimeout bounds one probe.
	upstreamProbeTimeout = 3 * time.Second
)

// startBackground starts the gateway's own background work once. It is called
// from Admin(), which the command builds before it serves anything, so the
// monitor runs for the process's life without extra wiring in main.
func (g *Gateway) startBackground() {
	g.bgOnce.Do(func() {
		go g.monitorUpstream()
	})
}

// monitorUpstream probes the app every upstreamCheckEvery until the process exits.
func (g *Gateway) monitorUpstream() {
	ticker := time.NewTicker(upstreamCheckEvery)
	defer ticker.Stop()
	g.probeUpstream(time.Now())
	for range ticker.C {
		g.probeUpstream(time.Now())
	}
}

// probeUpstream performs one check and publishes the transitions: down after
// upstreamDownAfter unreachable, up on the first success afterwards. The event
// is published after the lock is released, so a slow subscriber never blocks a
// probe.
func (g *Gateway) probeUpstream(now time.Time) {
	up := g.upstreamReachable()

	g.upstreamMu.Lock()
	threshold := g.upstreamDownAfter
	if threshold < 0 {
		threshold = upstreamDownAfter
	}
	wasTold := g.upstreamTold
	publishUp, publishDown := false, false
	if up {
		g.upstreamUp = true
		g.upstreamDownSince = time.Time{}
		g.upstreamTold = false
		if wasTold {
			publishUp = true
		}
	} else {
		if g.upstreamUp || g.upstreamDownSince.IsZero() {
			g.upstreamDownSince = now
		}
		g.upstreamUp = false
		if !wasTold && now.Sub(g.upstreamDownSince) >= threshold {
			g.upstreamTold = true
			publishDown = true
		}
	}
	g.upstreamMu.Unlock()

	if publishDown {
		g.publish(events.Event{TS: now, Kind: events.KindUpstreamDown, Reason: "the app behind Perimeter is unreachable"})
	}
	if publishUp {
		g.publish(events.Event{TS: now, Kind: events.KindUpstreamUp, Reason: "the app behind Perimeter answered again"})
	}
}

// upstreamReachable probes the upstream with HEAD, falling back to GET for
// origins that refuse HEAD. Any HTTP answer means the app is reachable; only a
// transport error (or timeout) means it is not.
func (g *Gateway) upstreamReachable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamProbeTimeout)
	defer cancel()
	probe := func(method string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, g.target.String()+"/", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Sentinel-Perimeter health check")
		return http.DefaultClient.Do(req)
	}
	resp, err := probe(http.MethodHead)
	if err == nil && (resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented) {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		resp, err = probe(http.MethodGet)
	}
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return true
}

// setUpstreamDownAfter changes the outage threshold; tests use it so a short
// outage can be proven without waiting a minute.
func (g *Gateway) setUpstreamDownAfter(d time.Duration) {
	g.upstreamMu.Lock()
	g.upstreamDownAfter = d
	g.upstreamMu.Unlock()
}

// upstreamStatus reports the last known health and when the outage began.
func (g *Gateway) upstreamStatus() (up bool, downSince time.Time) {
	g.upstreamMu.Lock()
	defer g.upstreamMu.Unlock()
	return g.upstreamUp, g.upstreamDownSince
}
