package protect

import (
	"hash/fnv"
	"strconv"
	"strings"
)

// trapPrefixWords are the shapes a trap prefix may take. They all read like a
// leftover internal export route: plausible enough that a copier follows it, and
// none of them is a name a real API would answer on by accident.
var trapPrefixWords = []string{
	"legacy-export",
	"archive-v1",
	"v0-export",
	"internal-export",
	"bulk-export",
	"legacy-feed",
	"archive-export",
	"export-v1",
	"admin-export",
	"partner-export",
}

// TrapPrefixFor picks the path the robots trap lives at: a stable, plausible,
// ASCII path below the app's own namespace that no real route owns.
//
// Stability matters more than novelty. A prefix is written into a deployed
// middleware, a robots.txt block and a git-ignored trap file; regenerating it
// would leave three pieces pointing at three different paths. So the choice is
// deterministic in the app's identity (id and name), and only the collision
// check against the app's real routes can move it.
//
// routes are the app's real paths. A prefix may never equal one or sit under one:
// a decoy under a real route would shadow the real route's own 404 behaviour, and
// a decoy on a real path would break it.
func TrapPrefixFor(app App, routes []string) string {
	seed := app.Name
	if app.ID != 0 {
		seed = app.Name + "\x00" + formatID(app.ID)
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(seed))
	start := int(h.Sum64() % uint64(len(trapPrefixWords)))

	real := normalizedRoutes(routes)
	for i := range trapPrefixWords {
		word := trapPrefixWords[(start+i)%len(trapPrefixWords)]
		for _, base := range prefixBases(real) {
			cand := "/" + word
			if base != "" {
				cand = base + "/" + word
			}
			if prefixFree(cand, real) {
				return cand
			}
		}
	}
	// Every word collided, which real apps never do; a numbered suffix keeps the
	// answer inside the contract's alphabet instead of falling back to something
	// outside it.
	for n := 2; ; n++ {
		cand := "/" + trapPrefixWords[start] + "-" + formatID(int64(n))
		if prefixFree(cand, real) {
			return cand
		}
	}
}

// prefixBases is the order a prefix is tried under. An app with /api routes is
// tried under /api first: "/api/v0-export" reads like a versioned export route
// beside the app's own routes, which is exactly the sort of path a copying agent
// follows without asking. With no API in sight the bare root is the plausible
// place, because that is where the app's own pages are.
func prefixBases(routes []string) []string {
	for _, r := range routes {
		if r == "/api" || strings.HasPrefix(r, "/api/") {
			return []string{"/api", ""}
		}
	}
	return []string{""}
}

// normalizedRoutes cleans the caller's route list into comparable path prefixes:
// slashes normalised, trailing slashes trimmed, the query and any wildcard gone.
func normalizedRoutes(routes []string) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		r = strings.TrimSpace(r)
		if r == "" || !strings.HasPrefix(r, "/") {
			continue
		}
		if i := strings.IndexAny(r, "?#"); i >= 0 {
			r = r[:i]
		}
		r = strings.TrimRight(r, "/*")
		if r == "" {
			r = "/"
		}
		out = append(out, r)
	}
	return out
}

// prefixFree reports whether cand avoids every real route both ways: cand is not
// under a real route, and no real route is under cand. The second half matters
// because "/api" as a prefix would swallow every /api/... route's 404.
func prefixFree(cand string, real []string) bool {
	for _, r := range real {
		if r == "/" {
			// The root route owns nothing below it in a mux, but a prefix equal to
			// it would be nonsense; only an exact match is a problem.
			if cand == "/" {
				return false
			}
			continue
		}
		if cand == r || strings.HasPrefix(cand, r+"/") || strings.HasPrefix(r, cand+"/") {
			return false
		}
	}
	return true
}

// ValidTrapPrefix reports whether prefix is the shape the middleware and
// robots.txt expect: a leading slash, then [a-z0-9/-] only.
func ValidTrapPrefix(prefix string) bool {
	if !strings.HasPrefix(prefix, "/") || len(prefix) < 2 || strings.HasSuffix(prefix, "/") {
		return false
	}
	for i := range len(prefix) {
		c := prefix[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '/', c == '-':
		default:
			return false
		}
	}
	return true
}

// formatID renders an int64 as a decimal string. It exists so the seed and the
// collision fallback read from one place.
func formatID(n int64) string {
	return strconv.FormatInt(n, 10)
}
