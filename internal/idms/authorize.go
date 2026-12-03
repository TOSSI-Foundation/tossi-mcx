// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// authRequest is a checked authorization request (RFC 6749 §4.1.1, RFC 7636 §4.3).
type authRequest struct {
	client    Client
	state     string
	scope     string // the granted scope, canonical order
	challenge string // code_challenge, S256
	nonce     string // OIDC nonce, optional
}

// authError is a refused authorization request. redirect=false (bad client_id or redirect_uri) is answered here and
// never redirected (RFC 6749 §4.1.2.1); otherwise the error goes back to the client in the redirect.
type authError struct {
	redirect bool
	status   int
	code     string
	desc     string
}

func redirectErr(code, desc string) *authError {
	return &authError{redirect: true, code: code, desc: desc}
}

// parseAuthRequest checks the OAuth parameters of GET and POST /authorize.
func (i *IdMS) parseAuthRequest(v url.Values) (authRequest, *authError) {
	var ar authRequest
	c, ok := i.clients[v.Get("client_id")]
	if !ok {
		return ar, &authError{status: http.StatusBadRequest, code: "invalid_request", desc: "unknown client_id"}
	}
	if v.Get("redirect_uri") != c.RedirectURI {
		return ar, &authError{status: http.StatusBadRequest, code: "invalid_request", desc: "redirect_uri does not match the registered one"}
	}
	ar.client = c
	switch state := v.Get("state"); {
	case state == "":
		return ar, redirectErr("invalid_request", "state is required")
	case len(state) > maxStateLen:
		return ar, redirectErr("invalid_request", "state is too long")
	default:
		ar.state = state
	}
	if v.Get("response_type") != "code" {
		return ar, redirectErr("unsupported_response_type", "response_type must be code")
	}
	scope, ok := grantScope(v.Get("scope"))
	if !ok {
		return ar, redirectErr("invalid_scope", "scope must be openid and 3gpp:mcptt:ptt_server")
	}
	ar.scope = scope
	if v.Get("code_challenge_method") != "S256" {
		return ar, redirectErr("invalid_request", "code_challenge_method must be S256")
	}
	if ar.challenge = v.Get("code_challenge"); !validChallenge(ar.challenge) {
		return ar, redirectErr("invalid_request", "code_challenge must be BASE64URL(SHA256(code_verifier))")
	}
	if ar.nonce = v.Get("nonce"); len(ar.nonce) > maxNonceLen {
		return ar, redirectErr("invalid_request", "nonce is too long")
	}
	return ar, nil
}

// authFail answers a refused authorization request.
func (i *IdMS) authFail(w http.ResponseWriter, ar authRequest, e *authError) {
	if !e.redirect {
		writeOAuthError(w, e.status, e.code, e.desc)
		return
	}
	q := url.Values{"error": {e.code}, "error_description": {e.desc}, "iss": {i.issuer}}
	if ar.state != "" {
		q.Set("state", ar.state)
	}
	redirect(w, ar.client.RedirectURI, q)
}

// authorizeForm is GET /authorize: the minimal login page for a browser. The native app skips it and POSTs.
func (i *IdMS) authorizeForm(w http.ResponseWriter, r *http.Request) {
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || repeated(v) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed or repeated parameter")
		return
	}
	ar, e := i.parseAuthRequest(v)
	if e != nil {
		i.authFail(w, ar, e)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	_ = loginForm.Execute(w, formData{
		Action: i.prefix + "/authorize", ClientID: ar.client.ID, RedirectURI: ar.client.RedirectURI,
		Scope: ar.scope, State: ar.state, Challenge: ar.challenge, Nonce: ar.nonce,
	})
}

// authorizeLogin is POST /authorize: check the OAuth parameters, then the password, then answer 302 with a code.
func (i *IdMS) authorizeLogin(w http.ResponseWriter, r *http.Request) {
	v, status, desc := readForm(w, r)
	if desc != "" {
		writeOAuthError(w, status, "invalid_request", desc)
		return
	}
	ar, e := i.parseAuthRequest(v)
	if e != nil {
		i.authFail(w, ar, e)
		return
	}
	username, password := v.Get("username"), v.Get("password")
	if username == "" || password == "" || len(username) > maxUsernameLen || len(password) > MaxPasswordLen {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}
	ip := clientIP(r)
	userKey, ipKey := "u\x00"+username, "i\x00"+ip
	if ok, wait := i.locks.begin(i.now(), userKey, ipKey); !ok {
		i.logf("idms: login refused, locked out user=%s ip=%s", mask(username), ip)
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many failed logins, try again later")
		return
	}
	user, ok := i.authenticate(r.Context(), username, password)
	if !ok {
		i.logf("idms: login failed user=%s ip=%s", mask(username), ip)
		writeOAuthError(w, http.StatusUnauthorized, "access_denied", "invalid username or password")
		return
	}
	i.locks.succeeded(userKey, ipKey)

	code, err := randomString(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	now := i.now()
	if !i.codes.put(now, code, grant{
		clientID: ar.client.ID, redirectURI: ar.client.RedirectURI, challenge: ar.challenge,
		username: user.Username, mcpttID: user.MCPTTID, scope: ar.scope, nonce: ar.nonce,
		authTime: now, expires: now.Add(i.codeLifetime),
	}) {
		i.logf("idms: code table full, login refused user=%s", mask(username))
		i.authFail(w, ar, redirectErr("temporarily_unavailable", "too many pending logins, try again later"))
		return
	}
	i.logf("idms: login ok user=%s mcptt=%s ip=%s", mask(username), mask(user.MCPTTID), ip)
	redirect(w, ar.client.RedirectURI, url.Values{"code": {code}, "state": {ar.state}, "iss": {i.issuer}})
}

// authenticate checks username and password. An unknown username is checked against a dummy hash of the same cost,
// so the answer and its timing do not tell whether the user exists.
func (i *IdMS) authenticate(ctx context.Context, username, password string) (User, bool) {
	select {
	case i.kdfSlots <- struct{}{}:
	case <-ctx.Done():
		return User{}, false
	}
	defer func() { <-i.kdfSlots }()
	set := i.currentUsers()
	u, known := set.byName[username]
	hash := set.dummyHash
	if known {
		hash = u.PasswordHash
	}
	ok := CheckPassword(hash, password)
	return u, ok && known
}

// grantScope checks the requested scope (absent = everything) and returns the granted one in canonical order. Every
// scope must be known and the MCPTT scope must be there: a token without it is useless at the SIP edge.
func grantScope(s string) (string, bool) {
	if strings.TrimSpace(s) == "" {
		return strings.Join(grantable, " "), true
	}
	seen := map[string]bool{}
	for _, f := range strings.Fields(s) {
		known := false
		for _, g := range grantable {
			known = known || f == g
		}
		if !known {
			return "", false
		}
		seen[f] = true
	}
	if !seen[ScopeMCPTT] {
		return "", false
	}
	var out []string
	for _, g := range grantable {
		if seen[g] {
			out = append(out, g)
		}
	}
	return strings.Join(out, " "), true
}

// validChallenge: an S256 code_challenge is BASE64URL(SHA-256) = 43 characters, 32 bytes (RFC 7636 §4.2).
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	b, err := b64urlDecode(c)
	return err == nil && len(b) == sha256.Size
}

// validVerifier: a code_verifier is 43-128 unreserved characters (RFC 7636 §4.1).
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for n := 0; n < len(v); n++ {
		c := v[n]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// pkceMatch: BASE64URL(SHA256(verifier)) == challenge, compared in constant time (RFC 7636 §4.6).
func pkceMatch(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// readForm reads a POST body: application/x-www-form-urlencoded, at most maxBodyBytes, no parameter twice (RFC 6749
// §3.1). Parameters in the URL query are ignored. desc != "" means refuse with status.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, int, string) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, http.StatusUnsupportedMediaType, "content type must be application/x-www-form-urlencoded"
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return nil, http.StatusBadRequest, "cannot read the request body"
	}
	v, err := url.ParseQuery(string(body))
	if err != nil || repeated(v) {
		return nil, http.StatusBadRequest, "malformed or repeated parameter"
	}
	return v, 0, ""
}

func repeated(v url.Values) bool {
	for _, vs := range v {
		if len(vs) > 1 {
			return true
		}
	}
	return false
}

// redirect answers 302 to base with params added to its query.
func redirect(w http.ResponseWriter, base string, params url.Values) {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	h := w.Header()
	h.Set("Location", base+sep+params.Encode())
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusFound)
}

// clientIP is the lockout key for the peer: its address, or its /64 for IPv6 (one host owns a whole /64). Proxy
// headers are not believed: the IdMS is reached directly.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.WithZone("").Prefix(64)
		return p.String()
	}
	return a.String()
}

// randomString is n random bytes, base64url without padding.
func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

type formData struct {
	Action, ClientID, RedirectURI, Scope, State, Challenge, Nonce string
}

// loginForm: html/template escapes every value for its context, so state, nonce and the rest cannot inject markup.
var loginForm = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TossiCore MCX sign-in</title></head>
<body>
<h1>TossiCore MCX sign-in</h1>
<form method="post" action="{{.Action}}">
<input type="hidden" name="response_type" value="code">
<input type="hidden" name="client_id" value="{{.ClientID}}">
<input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
<input type="hidden" name="scope" value="{{.Scope}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="code_challenge" value="{{.Challenge}}">
<input type="hidden" name="code_challenge_method" value="S256">
{{if .Nonce}}<input type="hidden" name="nonce" value="{{.Nonce}}">
{{end}}<p><label>Username <input name="username" autocomplete="username" required maxlength="128"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password" required maxlength="1024"></label></p>
<p><button type="submit">Sign in</button></p>
</form>
</body>
</html>
`))
