package adversary

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrOutOfScope is a target this install refuses to touch without an explicit
// opt-in. It is a 400 on the API: the request was understood and refused.
var ErrOutOfScope = errors.New("target is outside the allowed scope")

// CheckTarget validates a target before any request is made. A folder must
// exist; a URL must be http(s) and resolve inside loopback or a private
// network, unless both the operator's consent flag and the environment
// opt-in are set.
func CheckTarget(ctx context.Context, t Target, allowRemote bool) error {
	if strings.TrimSpace(t.URL) != "" {
		if _, err := CheckURL(ctx, t.URL, allowRemote); err != nil {
			return err
		}
	}
	if t.Kind == "folder" || strings.TrimSpace(t.Root) != "" {
		if strings.TrimSpace(t.Root) == "" {
			return errors.New("folder target has no root")
		}
		info, err := os.Stat(t.Root)
		if err != nil {
			return fmt.Errorf("target folder: %w", err)
		}
		if !info.IsDir() {
			return errors.New("target root is not a folder")
		}
		return nil
	}
	if strings.TrimSpace(t.URL) == "" {
		return errors.New("target has no url or folder")
	}
	return nil
}

// CheckURL normalizes and scope-checks one address. A bare host becomes
// http://. The host's addresses must all be loopback, private, link-local or
// unspecified unless remote access was opted into twice.
func CheckURL(ctx context.Context, raw string, allowRemote bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("target url is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target must be http or https, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("target url has no host")
	}
	if u.User != nil {
		return nil, errors.New("target url must not carry credentials")
	}

	// A literal IP is decided without a lookup.
	if ip := net.ParseIP(host); ip != nil {
		if privateIP(ip) {
			return u, nil
		}
		if allowRemote && remoteOptedIn() {
			return u, nil
		}
		return nil, scopeError(host)
	}

	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return u, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot resolve %s: %v", ErrOutOfScope, host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s resolves to no address", ErrOutOfScope, host)
	}
	for _, a := range addrs {
		if privateIP(a.IP) {
			continue
		}
		if allowRemote && remoteOptedIn() {
			return u, nil
		}
		return nil, scopeError(host)
	}
	return u, nil
}

// scopeError is the refusal every public address gets, worded so the operator
// knows both switches that would allow it.
func scopeError(host string) error {
	return fmt.Errorf("%w: %s is a public address. Vantage attacks only loopback and private targets. To test a site you own, set SENTINEL_VANTAGE_ALLOW_REMOTE=1 and tick the consent box in the run dialog", ErrOutOfScope, host)
}

// remoteOptedIn reports whether this install allows public targets at all.
func remoteOptedIn() bool {
	return strings.TrimSpace(os.Getenv("SENTINEL_VANTAGE_ALLOW_REMOTE")) == "1"
}

// privateIP is the set of addresses a local simulation may touch: loopback,
// RFC1918/ULA, link-local, CGNAT and the unspecified address.
func privateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true // 100.64.0.0/10, carrier-grade NAT
	}
	return false
}
