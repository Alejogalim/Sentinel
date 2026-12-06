package adversary

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"path"
	"sort"
	"strings"
)

// Fingerprint is the identity of a finding: the same weakness on the same
// surface has the same fingerprint on every run. That is what lets a report say
// "this is the row from last Tuesday" instead of starting from zero, and what
// lets a fix be confirmed closed instead of assumed.
//
// It is category | title | location, with the parts removed that change for
// reasons that do not change the finding:
//
//   - the line number in a file, because editing above a line moves it;
//   - the values in a query string, because ?url=a and ?url=b exercise the
//     same parameter;
//   - the scheme's default port and the port of a loopback address, because the
//     same app is served on a different port between runs;
//   - a trailing slash and the fragment, which address the same resource.
//
// Severity is deliberately not part of it: a finding that got worse is the same
// finding, and the screen should show it as such.
func Fingerprint(f Finding) string {
	sum := sha256.Sum256([]byte(fingerprintKey(f)))
	return hex.EncodeToString(sum[:])
}

// AssignFingerprints fills every finding's Fingerprint. When two findings in one
// run share a base identity - two credentials in one file, say - the evidence
// disambiguates them, so neither row is mistaken for the other on the next run.
func AssignFingerprints(fs []Finding) {
	counts := make(map[string]int, len(fs))
	for i := range fs {
		counts[Fingerprint(fs[i])]++
	}
	for i := range fs {
		base := Fingerprint(fs[i])
		if counts[base] > 1 {
			sum := sha256.Sum256([]byte(base + "\x00" + fs[i].Evidence))
			fs[i].Fingerprint = base[:16] + "-" + hex.EncodeToString(sum[:])[:8]
			continue
		}
		fs[i].Fingerprint = base
	}
}

// fingerprintKey is the pre-image of Fingerprint, kept separate so a test can
// assert what normalization did rather than only that two hashes matched.
func fingerprintKey(f Finding) string {
	return string(f.Category) + "\x00" + normalizeTitle(f.Title) + "\x00" + normLocation(f.Location)
}

// normalizeTitle collapses the whitespace a folded title can pick up. The
// titles are ours, so this is a guard, not a heuristic.
func normalizeTitle(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// normLocation reduces a location to the part that identifies the surface.
func normLocation(l Location) string {
	if u := strings.TrimSpace(l.URL); u != "" {
		return "url:" + normURL(u)
	}
	if f := strings.TrimSpace(l.File); f != "" {
		return "file:" + normPath(f)
	}
	return ""
}

// normURL lowercases the scheme and host, drops values the query keeps only as
// names, and drops the noise listed on Fingerprint.
func normURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		// An unparseable address is still a stable string: fingerprint it as it
		// came, so a broken target does not produce a fingerprint that changes
		// with the parser's mood.
		return strings.ToLower(raw)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if isLoopbackHost(host) {
		port = ""
	} else if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		// JoinHostPort brackets an IPv6 address; a bare one is ambiguous.
		host = "[" + host + "]"
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if p = strings.TrimSuffix(p, "/"); p == "" {
		p = "/"
	}
	return strings.ToLower(u.Scheme) + "://" + host + p + "?" + paramNames(u)
}

// paramNames renders a query as its parameter names, sorted: the shape of the
// request, not the payload a probe put in it.
func paramNames(u *url.URL) string {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) == 0 {
		return ""
	}
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, "&")
}

// normPath is a file location relative to whatever root it was reported under:
// forward slashes, no "./" prefix, no doubled separators.
func normPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = path.Clean(p)
	p = strings.TrimPrefix(p, "./")
	if p == "." {
		return ""
	}
	return p
}

// isLoopbackHost reports whether a host names this machine. A loopback target's
// port is an accident of what is running today, never part of the weakness.
func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
