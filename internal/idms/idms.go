// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package idms is TossiCore MCX's identity management server (IdMS), shaped after TS 33.180 §5.1.2 and annex B:
// the OpenID Connect authorization code flow with PKCE (RFC 6749, RFC 7636, S256 only) for the first-party Android
// client, ES256 JWT access tokens (RFC 7519, RFC 7515, RFC 7518 §3.4), and the Verifier the client SIP edge uses to
// check the Authorization: Bearer token on every REGISTER and INVITE (RFC 8898).
//
// Routes, under the issuer's path (/idms for https://192.0.2.10:8443/idms):
//
//	GET  /idms/authorize                         minimal HTML login form, the OAuth parameters escaped into it
//	POST /idms/authorize                         login: 302 Location: <redirect_uri>?code=..&state=..&iss=..
//	POST /idms/token                             code + code_verifier -> {access_token, token_type, expires_in, scope, id_token}
//	GET  /idms/.well-known/openid-configuration  discovery (public)
//	GET  /idms/jwks                              the public signing key (public)
//
// Answers of POST /idms/authorize: 302 with code (login ok) or with error= (a bad OAuth parameter, RFC 6749 §4.1.2.1);
// 400 JSON when client_id or redirect_uri is wrong (never redirected); 401 JSON access_denied for a bad username or
// password (the same answer for both); 429 JSON temporarily_unavailable with Retry-After while locked out.
package idms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
)

// The scopes the IdMS grants (TS 33.180 annex B.4: the MCPTT server's scope).
const (
	ScopeOpenID = "openid"
	ScopeMCPTT  = "3gpp:mcptt:ptt_server"
	ScopeMCData = "3gpp:mc:data_service" // TS 33.180 annex B: short data and file distribution
)

const (
	DefaultTokenLifetime = time.Hour        // access token and id_token
	DefaultCodeLifetime  = 60 * time.Second // authorization code
	Leeway               = 30 * time.Second // clock skew allowed on exp, nbf and iat
	MaxPasswordLen       = 1024             // bytes; longer passwords are refused everywhere
)

// Limits and the lockout policy.
const (
	maxBodyBytes    = 16 << 10 // a request body larger than this is refused (413)
	maxUsernameLen  = 128
	maxMCPTTIDLen   = 256
	maxStateLen     = 1024
	maxNonceLen     = 512
	maxCodeLen      = 128
	maxFailures     = 5                // failed logins per username, and per client IP, before a lockout
	lockoutDuration = 60 * time.Second // how long a lockout lasts
	failureWindow   = 15 * time.Minute // failures older than this are forgotten
	maxCodes        = 10000            // pending authorization codes (each needs a good password, so a high bound)
	maxTracked      = 50000            // lockout table entries; when full, new logins are refused (fail closed)
	pruneInterval   = 30 * time.Second // expired codes and lockouts are swept at most this often
)

// grantable is every scope the IdMS can grant, in the order it writes them.
var grantable = []string{ScopeOpenID, ScopeMCPTT, ScopeMCData}

// User is one IdMS account: who logs in and which MCPTT ID their tokens carry.
type User struct {
	Username     string // the login name
	MCPTTID      string // the MCPTT ID (a SIP URI) the token's mcptt_id claim carries
	PasswordHash string // pbkdf2-sha256$<iterations>$<b64 salt>$<b64 key>, made by HashPassword (cmd/mcx-passwd)
}

// Client is one OAuth client: a public native client (no secret; PKCE binds the code to the app instance).
type Client struct {
	ID          string // client_id
	RedirectURI string // the only redirect_uri accepted, compared byte for byte
}

// Config is what New needs.
type Config struct {
	Issuer     string            // iss claim and the base of every endpoint, e.g. https://192.0.2.10:8443/idms
	Audience   string            // aud claim of access tokens: the MCX server ("tossi-mcx")
	SigningKey *ecdsa.PrivateKey // EC P-256 (ES256)
	KeyID      string            // kid; empty = the key's RFC 7638 thumbprint
	Clients    []Client
	// Users are the accounts when UsersFile is empty. With UsersFile they are read from that file instead, and read
	// again whenever it changes (mcx-users, a change of password): no restart needed.
	Users     []User
	UsersFile string
	// RefreshFile keeps the refresh-token table (hashes only, mode 0600) across restarts; "" keeps it in memory.
	RefreshFile        string
	RefreshLifetime    time.Duration    // 0 = DefaultRefreshLifetime: an unused token's life
	RefreshMaxLifetime time.Duration    // 0 = DefaultRefreshMaxLifetime: a sign-in's longest life
	TokenLifetime      time.Duration    // 0 = DefaultTokenLifetime
	CodeLifetime       time.Duration    // 0 = DefaultCodeLifetime
	Now                func() time.Time // nil = time.Now; tests set their own clock
	// Logf, when set, receives one plain-ASCII line per security event (login ok/failed/locked, token issued, code
	// refused). Identities are masked (***<last4>); passwords, codes and tokens are never logged.
	Logf func(format string, args ...any)
}

// IdMS is the identity management server. It is safe for many goroutines at once.
type IdMS struct {
	issuer, audience, prefix string
	key                      *ecdsa.PrivateKey
	kid                      string
	clients                  map[string]Client       // client_id -> client
	users                    atomic.Pointer[userSet] // swapped whole on a reload or a password change
	usersFile                string
	usersMu                  sync.Mutex // one reload or password change at a time; guards the three below
	usersChecked             time.Time
	usersStamp               fileStamp
	usersBroken              bool
	refresh                  *refreshStore
	tokenLifetime            time.Duration
	codeLifetime             time.Duration
	now                      func() time.Time
	logf                     func(format string, args ...any)
	kdfSlots                 chan struct{} // bounds parallel password checks (each is ~100 ms of CPU)
	codes                    *codeStore
	locks                    *lockout
	verifier                 *Verifier
	csp                      string
	discovery, jwks          []byte // the two public documents, made once
	handler                  http.Handler
}

// New checks the configuration and makes a ready IdMS.
func New(cfg Config) (*IdMS, error) {
	prefix, err := issuerPath(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if cfg.Audience == "" {
		return nil, errors.New("idms: audience is empty")
	}
	if cfg.SigningKey == nil {
		return nil, errors.New("idms: no signing key")
	}
	if cfg.SigningKey.Curve != elliptic.P256() {
		return nil, errors.New("idms: signing key is not EC P-256 (ES256 needs P-256)")
	}
	pub, err := cfg.SigningKey.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("idms: signing key: %w", err)
	}
	kid := cfg.KeyID
	if kid == "" {
		kid = thumbprint(pub)
	}
	if cfg.TokenLifetime < 0 || cfg.CodeLifetime < 0 {
		return nil, errors.New("idms: negative token or code lifetime")
	}
	i := &IdMS{
		issuer:        cfg.Issuer,
		audience:      cfg.Audience,
		prefix:        prefix,
		key:           cfg.SigningKey,
		kid:           kid,
		clients:       make(map[string]Client, len(cfg.Clients)),
		tokenLifetime: cfg.TokenLifetime,
		codeLifetime:  cfg.CodeLifetime,
		now:           cfg.Now,
		logf:          cfg.Logf,
		kdfSlots:      make(chan struct{}, max(2, runtime.GOMAXPROCS(0)/4)),
		codes:         newCodeStore(maxCodes),
		locks:         newLockout(maxTracked),
	}
	if i.tokenLifetime == 0 {
		i.tokenLifetime = DefaultTokenLifetime
	}
	if i.codeLifetime == 0 {
		i.codeLifetime = DefaultCodeLifetime
	}
	if i.now == nil {
		i.now = time.Now
	}
	if i.logf == nil {
		i.logf = func(string, ...any) {}
	}

	if len(cfg.Clients) == 0 {
		return nil, errors.New("idms: no clients")
	}
	schemes := map[string]bool{}
	for n, c := range cfg.Clients {
		if c.ID == "" || c.RedirectURI == "" {
			return nil, fmt.Errorf("idms: client #%d: empty id or redirect URI", n+1)
		}
		if c.ID == cfg.Audience {
			// an id_token's aud is the client_id: it must never pass as an access token
			return nil, fmt.Errorf("idms: client #%d: client id equals the access token audience", n+1)
		}
		ru, err := url.Parse(c.RedirectURI)
		if err != nil || ru.Scheme == "" || ru.Fragment != "" || strings.ContainsAny(c.RedirectURI, " #\r\n") {
			return nil, fmt.Errorf("idms: client #%d: redirect URI must be absolute and without a fragment", n+1)
		}
		if _, dup := i.clients[c.ID]; dup {
			return nil, fmt.Errorf("idms: client #%d: duplicate client id", n+1)
		}
		i.clients[c.ID] = c
		schemes[ru.Scheme] = true
	}

	users := cfg.Users
	if cfg.UsersFile != "" {
		if len(cfg.Users) != 0 {
			return nil, errors.New("idms: give Users or UsersFile, not both")
		}
		if users, err = LoadUsersFile(cfg.UsersFile); err != nil {
			return nil, err
		}
		if i.usersStamp, err = stampOf(cfg.UsersFile); err != nil {
			return nil, fmt.Errorf("idms: %w", err)
		}
		i.usersFile, i.usersChecked = cfg.UsersFile, i.now()
	}
	set, err := newUserSet(users)
	if err != nil {
		return nil, err
	}
	i.users.Store(set)
	if len(users) == 0 {
		i.logf("idms: no MCX users yet: every sign-in is refused until the operator adds them (mcx-users)")
	}

	life, maxLife := cfg.RefreshLifetime, cfg.RefreshMaxLifetime
	if life == 0 {
		life = DefaultRefreshLifetime
	}
	if maxLife == 0 {
		maxLife = DefaultRefreshMaxLifetime
	}
	if life < 0 || maxLife < life {
		return nil, errors.New("idms: refresh lifetimes: 0 < RefreshLifetime <= RefreshMaxLifetime")
	}
	if i.refresh, err = newRefreshStore(cfg.RefreshFile, life, maxLife, i.now(), i.logf); err != nil {
		return nil, err
	}

	i.verifier = NewVerifier(i.issuer, i.audience, map[string]*ecdsa.PublicKey{kid: &cfg.SigningKey.PublicKey}, i.now)
	if err := i.selfTest(); err != nil {
		return nil, err
	}
	if i.discovery, err = i.discoveryDoc(); err != nil {
		return nil, err
	}
	if i.jwks, err = jwksDoc(pub, kid); err != nil {
		return nil, err
	}
	// form-action must allow the registered redirect schemes too: browsers apply it to the redirect after the POST
	formAction := "'self'"
	for s := range schemes {
		formAction += " " + s + ":"
	}
	i.csp = "default-src 'none'; form-action " + formAction + "; frame-ancestors 'none'; base-uri 'none'"
	i.handler = i.routes()
	return i, nil
}

// Handler serves every IdMS route (full paths, prefix included): mount it as mux.Handle("/idms/", idms.Handler()).
// It refuses requests that did not come over TLS.
func (i *IdMS) Handler() http.Handler { return i.handler }

// UserCount is how many accounts the IdMS has now.
func (i *IdMS) UserCount() int { return len(i.currentUsers().byName) }

// HasUser says whether an account carries this MC identity (in any spelling): who a one-to-one message may go to.
func (i *IdMS) HasUser(mcID string) bool {
	id, err := directory.ParseIdentity(mcID)
	return err == nil && i.currentUsers().byID[id]
}

// Verifier checks this IdMS's access tokens (for the SIP edge).
func (i *IdMS) Verifier() *Verifier { return i.verifier }

func (i *IdMS) routes() http.Handler {
	mux := http.NewServeMux()
	p := i.prefix
	mux.HandleFunc("GET "+p+"/authorize", i.authorizeForm)
	mux.HandleFunc("POST "+p+"/authorize", i.authorizeLogin)
	mux.HandleFunc("POST "+p+"/token", i.token)
	mux.HandleFunc("POST "+p+"/password", i.passwordChange)
	mux.HandleFunc("GET "+p+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writePublicJSON(w, i.discovery)
	})
	mux.HandleFunc("GET "+p+"/jwks", func(w http.ResponseWriter, _ *http.Request) {
		writePublicJSON(w, i.jwks)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", i.csp)
		// no Access-Control-* headers anywhere: no browser origin may read these answers
		if r.TLS == nil {
			writeOAuthError(w, http.StatusForbidden, "invalid_request", "TLS required")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// selfTest signs and verifies one token, so a bad key or clock setup fails at start, not at the first login.
func (i *IdMS) selfTest() error {
	now := i.now()
	tok, err := signJWT(i.key, jwtHeader{Alg: "ES256", Typ: "JWT", Kid: i.kid}, accessClaims{
		Iss: i.issuer, Aud: i.audience, Sub: "selftest", MCPTTID: "sip:selftest", ClientID: "selftest",
		Scope: ScopeMCPTT, Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(time.Minute).Unix(), Jti: "selftest",
	})
	if err != nil {
		return fmt.Errorf("idms: self test: %w", err)
	}
	if _, err := i.verifier.Verify(tok); err != nil {
		return fmt.Errorf("idms: self test: %w", err)
	}
	return nil
}

func (i *IdMS) discoveryDoc() ([]byte, error) {
	return json.Marshal(map[string]any{
		"issuer":                                i.issuer,
		"authorization_endpoint":                i.issuer + "/authorize",
		"token_endpoint":                        i.issuer + "/token",
		"jwks_uri":                              i.issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      grantable,
		"claims_supported": []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce",
			"mcptt_id", "client_id", "scope"},
		"authorization_response_iss_parameter_supported": true,
	})
}

// issuerPath checks the issuer and returns its path, the prefix of every route.
func issuerPath(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return "", errors.New("idms: issuer must be a plain https URL without query or fragment")
	}
	if strings.HasSuffix(u.Path, "/") {
		return "", errors.New("idms: issuer must not end in /")
	}
	return u.Path, nil
}

// checkUsers checks every user and that usernames and MCPTT IDs are unique. Errors name users by position, never by
// hash.
func checkUsers(users []User) error {
	names := make(map[string]bool, len(users))
	ids := make(map[string]bool, len(users))
	for n, u := range users {
		if !printableToken(u.Username, maxUsernameLen) {
			return fmt.Errorf("idms: user #%d: username must be 1-%d printable characters without spaces", n+1, maxUsernameLen)
		}
		if !strings.HasPrefix(u.MCPTTID, "sip:") || len(u.MCPTTID) < 5 || !printableToken(u.MCPTTID, maxMCPTTIDLen) {
			return fmt.Errorf("idms: user #%d: mcpttId must be a sip: URI", n+1)
		}
		if _, _, _, err := parseHash(u.PasswordHash); err != nil {
			return fmt.Errorf("idms: user #%d: password hash: %w", n+1, err)
		}
		if names[u.Username] {
			return fmt.Errorf("idms: user #%d: duplicate username", n+1)
		}
		if ids[u.MCPTTID] {
			return fmt.Errorf("idms: user #%d: duplicate mcpttId", n+1)
		}
		names[u.Username], ids[u.MCPTTID] = true, true
	}
	return nil
}

// printableToken reports whether s is valid UTF-8, 1..limit bytes, with no spaces or control characters.
func printableToken(s string, limit int) bool {
	if s == "" || len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// mask shows only the last four characters of an identity for logs, as plain ASCII; for a SIP or tel URI, of its user
// part: sip:001010100007488@ims... -> ***7488.
func mask(s string) string {
	for _, scheme := range []string{"sip:", "sips:", "tel:"} {
		if rest, ok := strings.CutPrefix(s, scheme); ok {
			s, _, _ = strings.Cut(rest, "@")
			break
		}
	}
	r := []rune(s)
	if len(r) <= 4 {
		return "***"
	}
	tail := []byte(string(r[len(r)-4:]))
	for n, c := range tail {
		if c < 0x21 || c > 0x7e {
			tail[n] = '?'
		}
	}
	return "***" + string(tail)
}
