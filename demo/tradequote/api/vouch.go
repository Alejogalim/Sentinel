package main

// Vouch: the verified client tier.
//
// A user enrols a passkey once; the server then hands the browser a short-lived
// token signed with an Ed25519 key. Both Tradequote and Perimeter can check that
// token with nothing but the published public key, so "is this a verified
// client?" needs no shared session store. There is no WebAuthn in internal/vouch:
// that package only signs and verifies the token, which keeps it testable
// without a browser.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Alejogalim/sentinel/internal/vouch"
)

const (
	// vouchCookieName is the whole session. Nothing about it is trusted beyond
	// the signature, so a client editing it only makes it invalid.
	vouchCookieName = "snt_vouch"
	// vouchTokenTTL is short on purpose: revoking a stolen token means waiting
	// at most this long, since there is no session table to delete.
	vouchTokenTTL = 15 * time.Minute
	// vouchCeremonyTTL bounds a half-finished register/login handshake.
	vouchCeremonyTTL = 5 * time.Minute
	vouchMaxBody     = 64 << 10
	vouchNameMax     = 64

	vouchRPID          = "localhost"
	vouchRPDisplayName = "Tradequote"
)

// vouchOrigins lists both ways the demo is opened: directly on :8080 and
// through Perimeter on :8000. The browser sends the page origin, so both must
// be accepted or enrolling behind the proxy would fail.
var vouchOrigins = []string{"http://localhost:8080", "http://localhost:8000"}

// errBadCeremony means "no usable register/login handshake under that id".
// Callers turn it into a 400 with a sentence rather than leaking internals.
var errBadCeremony = errors.New("vouch: unknown or expired ceremony session")

// vouchUser is one in-memory account. The demo has no user table: restarting
// the API forgets enrolments, and the user enrols again. That is honest for a
// demo and keeps the passkey logic small.
type vouchUser struct {
	name  string
	id    []byte // WebAuthn user handle, random and never shown
	creds []webauthn.Credential
}

func (u *vouchUser) WebAuthnID() []byte                         { return u.id }
func (u *vouchUser) WebAuthnName() string                       { return u.name }
func (u *vouchUser) WebAuthnDisplayName() string                { return u.name }
func (u *vouchUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// ceremony is a pending handshake. It lives in memory only and is deleted when
// used, so a captured response cannot be replayed.
type ceremony struct {
	data    webauthn.SessionData
	user    string
	kind    string // "register" | "login"
	expires time.Time
}

type vouchService struct {
	wa *webauthn.WebAuthn

	// mu guards users and sessions. Handlers hold it across the WebAuthn call
	// so a credential slice cannot be read by one request while another appends.
	mu       sync.Mutex
	users    map[string]*vouchUser
	sessions map[string]ceremony

	keyOnce sync.Once
	key     ed25519.PrivateKey
	keyErr  error
}

func newVouchService() (*vouchService, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          vouchRPID,
		RPDisplayName: vouchRPDisplayName,
		RPOrigins:     vouchOrigins,
	})
	if err != nil {
		return nil, fmt.Errorf("vouch: webauthn config: %w", err)
	}
	return &vouchService{
		wa:       wa,
		users:    make(map[string]*vouchUser),
		sessions: make(map[string]ceremony),
	}, nil
}

// signingKey loads the Ed25519 key on first use. Loading here rather than in
// main means a machine that never enrols never grows a key file.
func (v *vouchService) signingKey() (ed25519.PrivateKey, error) {
	v.keyOnce.Do(func() {
		v.key, v.keyErr = vouch.LoadOrCreateKey()
	})
	return v.key, v.keyErr
}

// verifyCookie checks the signed token from the request. It never trusts the
// cookie's text: the claims come back from vouch.Verify, or not at all.
func (v *vouchService) verifyCookie(r *http.Request) (vouch.Claims, bool) {
	c, err := r.Cookie(vouchCookieName)
	if err != nil {
		return vouch.Claims{}, false
	}
	priv, err := v.signingKey()
	if err != nil {
		return vouch.Claims{}, false
	}
	claims, err := vouch.Verify(priv.Public().(ed25519.PublicKey), c.Value, time.Now())
	if err != nil {
		return vouch.Claims{}, false
	}
	return claims, true
}

// newID is a random opaque id for a ceremony or a token's session field.
func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("vouch: random id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// putCeremonyLocked records a pending handshake and drops the expired ones, so
// the map cannot grow without bound in a long-running demo.
func (v *vouchService) putCeremonyLocked(kind, user string, data webauthn.SessionData) (string, error) {
	now := time.Now()
	for id, c := range v.sessions {
		if now.After(c.expires) {
			delete(v.sessions, id)
		}
	}
	id, err := newID()
	if err != nil {
		return "", err
	}
	v.sessions[id] = ceremony{data: data, user: user, kind: kind, expires: now.Add(vouchCeremonyTTL)}
	return id, nil
}

// takeCeremonyLocked consumes a handshake. A session id is single-use: finish
// either produces a credential or the user starts again, never both.
func (v *vouchService) takeCeremonyLocked(id, kind string) (ceremony, error) {
	c, ok := v.sessions[id]
	if !ok {
		return ceremony{}, errBadCeremony
	}
	delete(v.sessions, id)
	if c.kind != kind {
		return ceremony{}, errBadCeremony
	}
	if time.Now().After(c.expires) {
		return ceremony{}, errBadCeremony
	}
	return c, nil
}

// enrolled reports whether name already has at least one passkey.
func (v *vouchService) enrolled(name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	u := v.users[name]
	return u != nil && len(u.creds) > 0
}

// vouchInvited reports whether name is on TRADEQUOTE_VOUCH_INVITES, a comma-separated
// list read on every request. An unset or empty list admits nobody.
func vouchInvited(name string) bool {
	for _, invite := range strings.Split(os.Getenv("TRADEQUOTE_VOUCH_INVITES"), ",") {
		if strings.TrimSpace(invite) == name {
			return true
		}
	}
	return false
}

// userLocked returns the account for name, creating it on first enrolment.
func (v *vouchService) userLocked(name string) (*vouchUser, error) {
	if u := v.users[name]; u != nil {
		return u, nil
	}
	handle := make([]byte, 16)
	if _, err := rand.Read(handle); err != nil {
		return nil, fmt.Errorf("vouch: user handle: %w", err)
	}
	u := &vouchUser{name: name, id: handle}
	v.users[name] = u
	return u, nil
}

func (v *vouchService) beginRegistration(name string) (string, *protocol.CredentialCreation, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	u, err := v.userLocked(name)
	if err != nil {
		return "", nil, err
	}
	opts := []webauthn.RegistrationOption{
		// Preferred, not required: a passkey is the point, but a browser with
		// only non-resident authenticators should still be able to enrol.
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	}
	if len(u.creds) > 0 {
		opts = append(opts, webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()))
	}

	creation, session, err := v.wa.BeginRegistration(u, opts...)
	if err != nil {
		return "", nil, fmt.Errorf("vouch: begin registration: %w", err)
	}
	id, err := v.putCeremonyLocked("register", name, *session)
	if err != nil {
		return "", nil, err
	}
	return id, creation, nil
}

func (v *vouchService) finishRegistration(sessionID string, r *http.Request) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	c, err := v.takeCeremonyLocked(sessionID, "register")
	if err != nil {
		return err
	}
	u := v.users[c.user]
	if u == nil {
		return errBadCeremony
	}
	cred, err := v.wa.FinishRegistration(u, c.data, r)
	if err != nil {
		// The error text is safe (shape/challenge problems, no credential
		// material), but the handler shows the user a fixed sentence anyway.
		return fmt.Errorf("vouch: finish registration: %w", err)
	}

	// Re-enrolling the same authenticator replaces its record instead of
	// growing a duplicate the login step would then have to disambiguate.
	replaced := false
	for i := range u.creds {
		if bytes.Equal(u.creds[i].ID, cred.ID) {
			u.creds[i] = *cred
			replaced = true
			break
		}
	}
	if !replaced {
		u.creds = append(u.creds, *cred)
	}
	return nil
}

func (v *vouchService) beginLogin(name string) (string, *protocol.CredentialAssertion, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	u := v.users[name]
	if u == nil || len(u.creds) == 0 {
		return "", nil, errBadCeremony
	}
	assertion, session, err := v.wa.BeginLogin(u)
	if err != nil {
		return "", nil, fmt.Errorf("vouch: begin login: %w", err)
	}
	id, err := v.putCeremonyLocked("login", name, *session)
	if err != nil {
		return "", nil, err
	}
	return id, assertion, nil
}

// finishLogin returns the signed token and its lifetime in seconds. The token
// names the user from the stored ceremony, never from the request body, so a
// client cannot log in as somebody else by editing a field.
func (v *vouchService) finishLogin(sessionID string, r *http.Request) (string, int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	c, err := v.takeCeremonyLocked(sessionID, "login")
	if err != nil {
		return "", 0, err
	}
	u := v.users[c.user]
	if u == nil {
		return "", 0, errBadCeremony
	}
	cred, err := v.wa.FinishLogin(u, c.data, r)
	if err != nil {
		return "", 0, fmt.Errorf("vouch: finish login: %w", err)
	}
	for i := range u.creds {
		if bytes.Equal(u.creds[i].ID, cred.ID) {
			u.creds[i] = *cred
			break
		}
	}

	priv, err := v.signingKey()
	if err != nil {
		return "", 0, err
	}
	session, err := newID()
	if err != nil {
		return "", 0, err
	}
	exp := time.Now().Add(vouchTokenTTL)
	tok, err := vouch.Sign(priv, vouch.Claims{
		User:    u.name,
		Tier:    vouch.TierVerified,
		Session: session,
		Exp:     exp.Unix(),
	})
	if err != nil {
		return "", 0, fmt.Errorf("vouch: sign token: %w", err)
	}
	return tok, int(vouchTokenTTL / time.Second), nil
}

func (s *server) handleVouchRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	v := s.vouch
	if v == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vouch is not available on this server"})
		return
	}

	var req struct {
		Name string `json:"name"`
	}
	if !decodeVouchBody(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		badRequest(w, "name is required to enrol a passkey")
		return
	}
	if len([]rune(name)) > vouchNameMax {
		badRequest(w, fmt.Sprintf("name must be %d characters or fewer", vouchNameMax))
		return
	}
	if !vouchInvited(name) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "enrolment is by invitation"})
		return
	}
	// An enrolled name belongs to its passkey holder: anyone else who asks for it
	// is refused, while that holder (a valid cookie for the same name) may add one.
	if v.enrolled(name) {
		if claims, ok := v.verifyCookie(r); !ok || claims.User != name {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "this name already has a passkey"})
			return
		}
	}

	id, creation, err := v.beginRegistration(name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not start passkey registration"})
		return
	}
	// The browser wants {publicKey: ...}; returning it whole plus the ceremony
	// id means the UI does not have to reshape the library's JSON.
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId": id,
		"publicKey": creation.Response,
	})
}

func (s *server) handleVouchRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	v := s.vouch
	if v == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vouch is not available on this server"})
		return
	}

	req, credReq, ok := vouchFinishRequest(w, r)
	if !ok {
		return
	}
	if err := v.finishRegistration(req.SessionID, credReq); err != nil {
		if errors.Is(err, errBadCeremony) {
			badRequest(w, "that passkey registration session is unknown or has expired; start again")
			return
		}
		badRequest(w, "the passkey could not be verified; try again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleVouchLoginBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	v := s.vouch
	if v == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vouch is not available on this server"})
		return
	}

	var req struct {
		Name string `json:"name"`
	}
	if !decodeVouchBody(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		badRequest(w, "name is required to sign in with a passkey")
		return
	}
	if len([]rune(name)) > vouchNameMax {
		badRequest(w, fmt.Sprintf("name must be %d characters or fewer", vouchNameMax))
		return
	}

	id, assertion, err := v.beginLogin(name)
	if err != nil {
		if errors.Is(err, errBadCeremony) {
			badRequest(w, "no passkey is registered for that name")
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not start passkey sign-in"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId": id,
		"publicKey": assertion.Response,
	})
}

func (s *server) handleVouchLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	v := s.vouch
	if v == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vouch is not available on this server"})
		return
	}

	req, credReq, ok := vouchFinishRequest(w, r)
	if !ok {
		return
	}
	token, maxAge, err := v.finishLogin(req.SessionID, credReq)
	if err != nil {
		if errors.Is(err, errBadCeremony) {
			badRequest(w, "that passkey sign-in session is unknown or has expired; start again")
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the passkey could not be verified"})
		return
	}

	// HttpOnly: script cannot read the token. SameSite=Lax: enough for the demo
	// to be opened directly or through Perimeter, without inviting cross-site
	// posts. Secure is off because the demo runs on plain http://localhost;
	// a real deployment would set it.
	http.SetCookie(w, vouchSessionCookie(token, maxAge))
	writeJSON(w, http.StatusOK, map[string]any{"verified": true})
}

// vouchSessionCookie is the one cookie the verified tier sets. Kept as a
// function so its attributes can be asserted without a browser ceremony.
func vouchSessionCookie(token string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     vouchCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func (s *server) handleVouchStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	// A server without Vouch says "not verified" rather than failing: the tier
	// is opt-in, and basic access must keep working without it.
	if s.vouch == nil {
		writeJSON(w, http.StatusOK, map[string]any{"verified": false, "user": "", "tier": ""})
		return
	}
	claims, ok := s.vouch.verifyCookie(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"verified": false, "user": "", "tier": ""})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"verified": true,
		"user":     claims.User,
		"tier":     vouch.TierVerified,
	})
}

func (s *server) handleVouchLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     vouchCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleMaterialsExport is the one endpoint that requires a verified client.
// It stays behind /api/materials/export; the more specific pattern wins over
// the catalogue's /api/materials/ prefix route.
func (s *server) handleMaterialsExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	if s.vouch == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "verified client tier required"})
		return
	}
	if _, ok := s.vouch.verifyCookie(r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "verified client tier required"})
		return
	}
	writeJSON(w, http.StatusOK, s.catalog)
}

// decodeVouchBody reads a small JSON body with the same cap-and-unknown-fields
// discipline as the rest of this API.
func decodeVouchBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, vouchMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		badRequest(w, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

type vouchFinishBody struct {
	SessionID  string          `json:"sessionId"`
	Credential json.RawMessage `json:"credential"`
}

// vouchFinishRequest splits the ceremony id from the credential, then rebuilds
// a request whose body is only the credential. go-webauthn parses that request
// body itself, so this is how the wrapper stays out of its way.
func vouchFinishRequest(w http.ResponseWriter, r *http.Request) (vouchFinishBody, *http.Request, bool) {
	var req vouchFinishBody
	if !decodeVouchBody(w, r, &req) {
		return req, nil, false
	}
	if req.SessionID == "" {
		badRequest(w, "sessionId is required")
		return req, nil, false
	}
	if len(req.Credential) == 0 || string(req.Credential) == "null" {
		badRequest(w, "credential is required")
		return req, nil, false
	}
	credReq := r.Clone(r.Context())
	credReq.Body = io.NopCloser(bytes.NewReader(req.Credential))
	credReq.ContentLength = int64(len(req.Credential))
	return req, credReq, true
}
