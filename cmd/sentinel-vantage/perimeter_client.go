package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// A packaged gateway serves a self-signed certificate and a bearer token, so the
// desktop pins the leaf instead of trusting a chain. The two refusals are words
// the setup card shows as they are.
var (
	errPerimeterCert = errors.New("certificate does not match the package")
	errPerimeterAuth = errors.New("token refused")
)

// perimeterAdminTimeout bounds one admin call. A gateway that does not answer in
// five seconds is down as far as the screen is concerned; the event stream is
// the exception and has no timeout.
const perimeterAdminTimeout = 5 * time.Second

// perimeterClient talks to one gateway's admin API: pinned TLS per target, bearer
// token when the target has one, and plain-word errors for the three failures a
// person can act on (wrong certificate, wrong token, unreachable host).
type perimeterClient struct {
	base  *url.URL
	token string
	hc    *http.Client
	sse   *http.Client
}

// validateAdminURL checks an admin address and refuses to send a token in clear
// text to another machine. A loopback gateway is the dev stack, where plain http
// never leaves the host.
func validateAdminURL(raw, token string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%s is not an http or https address", strings.TrimSpace(raw))
	}
	if strings.TrimSpace(token) != "" && u.Scheme == "http" && !isLoopbackHost(u.Host) {
		return fmt.Errorf("the token cannot be sent over plain http to %s; use https or a loopback address", u.Host)
	}
	return nil
}

// validatePublicURL checks the address visitors use: http or https, with a host.
func validatePublicURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("publicUrl must be an http or https address")
	}
	return nil
}

// isLoopbackHost reports whether a host (with an optional port) names this
// machine. A missing scheme is fine: callers pass url.Host mostly.
func isLoopbackHost(raw string) bool {
	host := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackURL reports whether an address points at this machine.
func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return isLoopbackHost(u.Host)
}

// newPerimeterClient builds the pinned client a target's address and token call
// for. The pin is compared against sha256 of the leaf certificate DER in
// constant time, and the certificate is not otherwise validated: the package
// ships a self-signed pair on purpose.
func newPerimeterClient(t store.PerimeterTarget) (*perimeterClient, error) {
	raw := strings.TrimSpace(t.AdminURL)
	if raw == "" {
		return nil, errors.New("the Perimeter admin address is not set")
	}
	if err := validateAdminURL(raw, t.Token); err != nil {
		return nil, err
	}
	base, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not an http or https address", raw)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if base.Scheme == "https" {
		pin := strings.ToLower(strings.TrimSpace(t.CertSHA256))
		tr.TLSClientConfig = &tls.Config{
			// The chain is self-signed by design; the leaf pin below is the
			// authentication, and it is why this is not a hole.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if pin == "" || len(rawCerts) == 0 {
					return errPerimeterCert
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
					return errPerimeterCert
				}
				return nil
			},
		}
	}
	// A redirect would re-send the bearer token to wherever the gateway points.
	// The admin API never redirects, so a 3xx is answered as it is.
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &perimeterClient{
		base:  base,
		token: strings.TrimSpace(t.Token),
		hc:    &http.Client{Transport: tr, Timeout: perimeterAdminTimeout, CheckRedirect: noRedirect},
		sse:   &http.Client{Transport: tr, CheckRedirect: noRedirect}, // no timeout: the stream is long-lived
	}, nil
}

// host is what "cannot reach …" names: the address without its scheme.
func (c *perimeterClient) host() string {
	if c.base == nil {
		return "the gateway"
	}
	return c.base.Host
}

// url joins an admin path (with an optional query) onto the base address.
func (c *perimeterClient) url(path string) string {
	base := strings.TrimSuffix(c.base.String(), "/")
	if path == "" {
		return base + "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}

// classify turns a transport error into the sentence the setup card shows.
func (c *perimeterClient) classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errPerimeterCert) {
		return errPerimeterCert
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return fmt.Errorf("cannot reach %s: timed out", c.host())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("cannot reach %s: timed out", c.host())
	}
	return fmt.Errorf("cannot reach %s", c.host())
}

// statusError maps a non-2xx answer. An auth refusal is its own sentence; every
// other failure carries the gateway's own message when it sent one.
func (c *perimeterClient) statusError(path string, res *http.Response) error {
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 8<<10))
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return errPerimeterAuth
	}
	var answer struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &answer) == nil && strings.TrimSpace(answer.Error) != "" {
		return fmt.Errorf("perimeter: %s: %s", path, strings.TrimSpace(answer.Error))
	}
	return fmt.Errorf("perimeter: %s: %s", path, res.Status)
}

// rawCall sends one admin request and returns the answer body verbatim, so relay
// routes do not reshape what the gateway said.
func (c *perimeterClient) rawCall(ctx context.Context, method, path string, in any) ([]byte, error) {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, c.classify(err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, c.statusError(path, res)
	}
	return io.ReadAll(io.LimitReader(res.Body, 8<<20))
}

// jsonCall is rawCall with the answer decoded into out.
func (c *perimeterClient) jsonCall(ctx context.Context, method, path string, in, out any) error {
	body, err := c.rawCall(ctx, method, path, in)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("perimeter: %s: %w", path, err)
	}
	return nil
}

// watchEvents subscribes to the gateway's /events stream and calls fn for every
// event until the stream ends or ctx is done. onOpen runs once the gateway
// accepted the subscription, which is what a successful connection means.
func (c *perimeterClient) watchEvents(ctx context.Context, onOpen func(), fn func(events.Event)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url("/events"), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.sse.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return c.classify(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return c.statusError("/events", res)
	}
	if onOpen != nil {
		onOpen()
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if raw == "" {
			continue
		}
		var e events.Event
		if json.Unmarshal([]byte(raw), &e) != nil {
			continue
		}
		fn(e)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("cannot reach %s", c.host())
	}
	return nil
}
