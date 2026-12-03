// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type tokenJSON struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

func decodeToken(t *testing.T, rec *httptest.ResponseRecorder) tokenJSON {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("token: status %d: %s", rec.Code, rec.Body)
	}
	var tj tokenJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &tj); err != nil {
		t.Fatal(err)
	}
	return tj
}

func TestFullCodeFlow(t *testing.T) {
	e := newEnv(t)
	verifier, challenge := pkcePair(t)
	code := e.login("alice", alicePass, challenge)
	if len(code) != 43 {
		t.Fatalf("code is %d characters, want 43 (32 random bytes)", len(code))
	}
	rec := e.exchange(code, verifier, nil)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("token Cache-Control %q, want no-store", cc)
	}
	tj := decodeToken(t, rec)
	if tj.TokenType != "Bearer" || tj.ExpiresIn != 3600 || tj.Scope != fullScope || tj.AccessToken == "" || tj.IDToken == "" {
		t.Fatalf("token response %+v", tj)
	}
	c, err := e.idms.Verifier().Verify(tj.AccessToken)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	want := Claims{Subject: "alice", MCPTTID: aliceMCPTT, ClientID: testClient, Scope: fullScope, ID: c.ID,
		Expiry: e.clock.Now().Add(time.Hour)}
	if c != want || c.ID == "" || !c.HasScope(ScopeMCPTT) {
		t.Fatalf("claims %+v, want %+v", c, want)
	}
	// the header is exactly {alg, typ, kid}
	hb, _ := base64.RawURLEncoding.DecodeString(strings.Split(tj.AccessToken, ".")[0])
	if string(hb) != `{"alg":"ES256","typ":"JWT","kid":"k1"}` {
		t.Errorf("header %s", hb)
	}
	// the id_token is for the app: right claims, and the SIP edge's verifier refuses it (aud = client_id)
	pb, _ := base64.RawURLEncoding.DecodeString(strings.Split(tj.IDToken, ".")[1])
	var idc map[string]any
	if err := json.Unmarshal(pb, &idc); err != nil {
		t.Fatal(err)
	}
	if idc["aud"] != testClient || idc["sub"] != "alice" || idc["mcptt_id"] != aliceMCPTT || idc["iss"] != testIssuer {
		t.Errorf("id_token claims %v", idc)
	}
	if _, err := e.idms.Verifier().Verify(tj.IDToken); err == nil {
		t.Error("id_token accepted as an access token")
	}
	// leeway: valid 29 s after exp, expired at 31 s
	e.clock.Advance(time.Hour + 29*time.Second)
	if _, err := e.idms.Verifier().Verify(tj.AccessToken); err != nil {
		t.Errorf("within leeway: %v", err)
	}
	e.clock.Advance(2 * time.Second)
	if _, err := e.idms.Verifier().Verify(tj.AccessToken); !errors.Is(err, ErrTokenExpired) || !errors.Is(err, ErrInvalidToken) {
		t.Errorf("after exp+leeway: %v, want ErrTokenExpired", err)
	}
}

// TestFlowOverTLS runs the flow the way the app does: a real TLS connection, the 302 not followed.
func TestFlowOverTLS(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewTLSServer(e.h)
	defer srv.Close()
	cl := srv.Client()
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	verifier, challenge := pkcePair(t)
	resp, err := cl.PostForm(srv.URL+"/idms/authorize", authParams(challenge, "bob", bobPass))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, testRedirect+"?") {
		t.Fatalf("authorize: %d Location %q", resp.StatusCode, loc)
	}
	u, _ := url.Parse(loc)
	resp, err = cl.PostForm(srv.URL+"/idms/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {testRedirect},
		"client_id": {testClient}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tj tokenJSON
	if err := json.NewDecoder(resp.Body).Decode(&tj); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("token: %d %v", resp.StatusCode, err)
	}
	if c, err := e.idms.Verifier().Verify(tj.AccessToken); err != nil || c.MCPTTID != bobMCPTT {
		t.Fatalf("verify: %+v %v", c, err)
	}
}

func TestAuthorizeRequestErrors(t *testing.T) {
	_, challenge := pkcePair(t)
	cases := []struct {
		name     string
		mod      func(url.Values)
		raw      string // instead of the form, when set
		status   int
		redirect bool   // the error goes back in a 302
		want     string // error code
		state    bool   // state echoed in the redirect
	}{
		{"unknown client", func(v url.Values) { v.Set("client_id", "evil") }, "", 400, false, "invalid_request", false},
		{"missing redirect", func(v url.Values) { v.Del("redirect_uri") }, "", 400, false, "invalid_request", false},
		{"redirect other host", func(v url.Values) { v.Set("redirect_uri", "https://evil.example/cb") }, "", 400, false, "invalid_request", false},
		{"redirect trailing slash", func(v url.Values) { v.Set("redirect_uri", testRedirect+"/") }, "", 400, false, "invalid_request", false},
		{"redirect extra query", func(v url.Values) { v.Set("redirect_uri", testRedirect+"?x=1") }, "", 400, false, "invalid_request", false},
		{"redirect case", func(v url.Values) { v.Set("redirect_uri", "org.tossi.mcx:/OAuth2redirect") }, "", 400, false, "invalid_request", false},
		{"redirect of other client", func(v url.Values) { v.Set("redirect_uri", otherRedir) }, "", 400, false, "invalid_request", false},
		{"plain PKCE", func(v url.Values) { v.Set("code_challenge_method", "plain") }, "", 302, true, "invalid_request", true},
		{"no PKCE method", func(v url.Values) { v.Del("code_challenge_method") }, "", 302, true, "invalid_request", true},
		{"no challenge", func(v url.Values) { v.Del("code_challenge") }, "", 302, true, "invalid_request", true},
		{"short challenge", func(v url.Values) { v.Set("code_challenge", "abc") }, "", 302, true, "invalid_request", true},
		{"challenge bad chars", func(v url.Values) { v.Set("code_challenge", strings.Repeat("+", 43)) }, "", 302, true, "invalid_request", true},
		{"no state", func(v url.Values) { v.Del("state") }, "", 302, true, "invalid_request", false},
		{"state too long", func(v url.Values) { v.Set("state", strings.Repeat("s", maxStateLen+1)) }, "", 302, true, "invalid_request", false},
		{"response_type token", func(v url.Values) { v.Set("response_type", "token") }, "", 302, true, "unsupported_response_type", true},
		{"unknown scope", func(v url.Values) { v.Set("scope", "openid admin") }, "", 302, true, "invalid_scope", true},
		{"scope without mcptt", func(v url.Values) { v.Set("scope", "openid") }, "", 302, true, "invalid_scope", true},
		{"repeated parameter", nil, "client_id=" + testClient + "&client_id=" + testClient, 400, false, "invalid_request", false},
		{"no username", func(v url.Values) { v.Del("username") }, "", 400, false, "invalid_request", false},
		{"no password", func(v url.Values) { v.Del("password") }, "", 400, false, "invalid_request", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			v := authParams(challenge, "alice", alicePass)
			body := v.Encode()
			if tc.mod != nil {
				tc.mod(v)
				body = v.Encode()
			}
			if tc.raw != "" {
				body = tc.raw
			}
			rec := e.do(http.MethodPost, "/idms/authorize", "192.0.2.10", "application/x-www-form-urlencoded", body)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if !tc.redirect {
				if rec.Header().Get("Location") != "" {
					t.Fatal("redirected to an unverified client")
				}
				if got := oauthError(t, rec); got != tc.want {
					t.Fatalf("error %q, want %q", got, tc.want)
				}
				return
			}
			base, q := location(t, rec)
			if base != testRedirect || q.Get("error") != tc.want || q.Get("code") != "" {
				t.Fatalf("redirect %s %v, want error %s", base, q, tc.want)
			}
			if got := q.Get("state") == "st-42"; got != tc.state {
				t.Fatalf("state echoed = %v, want %v", got, tc.state)
			}
			if e.idms.codes.len() != 0 {
				t.Fatal("a code was issued")
			}
		})
	}
}

func TestAuthorizeBodyRules(t *testing.T) {
	e := newEnv(t)
	_, challenge := pkcePair(t)
	v := authParams(challenge, "alice", alicePass)
	if rec := e.do(http.MethodPost, "/idms/authorize", "192.0.2.10", "application/json", v.Encode()); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("json content type: %d", rec.Code)
	}
	v.Set("nonce", strings.Repeat("n", maxBodyBytes))
	if rec := e.postForm("/idms/authorize", "192.0.2.10", v); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("17 KB body: %d", rec.Code)
	}
	// parameters in the URL query are not believed on POST
	req := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:8443/idms/authorize?username=alice&password="+alicePass,
		strings.NewReader(url.Values{"client_id": {testClient}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Errorf("query parameters used: %d", rec.Code)
	}
}

func TestTokenErrors(t *testing.T) {
	cases := []struct {
		name   string
		run    func(e *env, code, verifier string) *httptest.ResponseRecorder
		status int
		want   string
	}{
		{"wrong verifier", func(e *env, code, _ string) *httptest.ResponseRecorder {
			other, _ := pkcePair(e.t)
			return e.exchange(code, other, nil)
		}, 400, "invalid_grant"},
		{"replayed code", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			decodeToken(e.t, e.exchange(code, verifier, nil))
			return e.exchange(code, verifier, nil)
		}, 400, "invalid_grant"},
		{"code burned by a failed try", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			other, _ := pkcePair(e.t)
			e.exchange(code, other, nil)
			return e.exchange(code, verifier, nil)
		}, 400, "invalid_grant"},
		{"expired code", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			e.clock.Advance(DefaultCodeLifetime)
			return e.exchange(code, verifier, nil)
		}, 400, "invalid_grant"},
		{"wrong redirect_uri", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			return e.exchange(code, verifier, func(v url.Values) { v.Set("redirect_uri", testRedirect+"x") })
		}, 400, "invalid_grant"},
		{"code of another client", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			return e.exchange(code, verifier, func(v url.Values) { v.Set("client_id", otherClient); v.Set("redirect_uri", otherRedir) })
		}, 400, "invalid_grant"},
		{"unknown client", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			return e.exchange(code, verifier, func(v url.Values) { v.Set("client_id", "evil") })
		}, 401, "invalid_client"},
		{"verifier is the challenge (plain)", func(e *env, code, _ string) *httptest.ResponseRecorder {
			// a plain-method client would send the challenge itself; S256 of it does not match
			return e.exchange(code, e.lastChallenge, nil)
		}, 400, "invalid_grant"},
		{"short verifier", func(e *env, code, _ string) *httptest.ResponseRecorder {
			return e.exchange(code, "abc", nil)
		}, 400, "invalid_request"},
		{"no grant_type", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			return e.exchange(code, verifier, func(v url.Values) { v.Del("grant_type") })
		}, 400, "invalid_request"},
		{"password grant", func(e *env, code, verifier string) *httptest.ResponseRecorder {
			return e.exchange(code, verifier, func(v url.Values) { v.Set("grant_type", "password") })
		}, 400, "unsupported_grant_type"},
		{"unknown code", func(e *env, _, verifier string) *httptest.ResponseRecorder {
			return e.exchange(strings.Repeat("A", 43), verifier, nil)
		}, 400, "invalid_grant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			verifier, challenge := pkcePair(t)
			e.lastChallenge = challenge
			code := e.login("alice", alicePass, challenge)
			rec := tc.run(e, code, verifier)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if got := oauthError(t, rec); got != tc.want {
				t.Fatalf("error %q, want %q", got, tc.want)
			}
			if strings.Contains(rec.Body.String(), "access_token") {
				t.Fatal("token issued")
			}
		})
	}
}

func TestLoginFormEscapes(t *testing.T) {
	e := newEnv(t)
	_, challenge := pkcePair(t)
	v := authParams(challenge, "", "")
	v.Del("username")
	v.Del("password")
	v.Set("state", `"><script>alert(1)</script>`)
	v.Set("nonce", `'><img src=x onerror=alert(2)>`)
	rec := e.do(http.MethodGet, "/idms/authorize?"+v.Encode(), "192.0.2.10", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, bad := range []string{"<script", "<img", `"><script`, `'><img`} {
		if strings.Contains(body, bad) {
			t.Fatalf("unescaped %q in the form", bad)
		}
	}
	if !strings.Contains(body, `value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`) {
		t.Fatal("state not echoed escaped")
	}
	if !strings.Contains(body, `name="code_challenge" value="`+challenge+`"`) || !strings.Contains(body, `action="/idms/authorize"`) {
		t.Fatal("form lacks the OAuth parameters")
	}
	h := rec.Header()
	if !strings.HasPrefix(h.Get("Content-Type"), "text/html") || h.Get("Cache-Control") != "no-store" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "form-action 'self' org.tossi") || h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers %v", h)
	}
	// a wrong client on GET is answered here, not redirected
	v.Set("client_id", "evil")
	if rec := e.do(http.MethodGet, "/idms/authorize?"+v.Encode(), "192.0.2.10", "", ""); rec.Code != 400 || rec.Header().Get("Location") != "" {
		t.Fatalf("bad client: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestTLSRequired(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/idms/jwks", "/idms/token", "/idms/authorize"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443"+path, nil) // no TLS
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s over cleartext: %d", path, rec.Code)
		}
	}
}

func TestNoCORSAndMethods(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/idms/jwks", 200},
		{http.MethodGet, "/idms/.well-known/openid-configuration", 200},
		{http.MethodOptions, "/idms/token", 405},
		{http.MethodGet, "/idms/token", 405},
		{http.MethodPut, "/idms/authorize", 405},
		{http.MethodGet, "/idms/admin", 404},
		{http.MethodGet, "/jwks", 404},
	} {
		req := httptest.NewRequest(tc.method, "https://127.0.0.1:8443"+tc.path, nil)
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, rec.Code, tc.status)
		}
		for k := range rec.Header() {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("%s %s: CORS header %s", tc.method, tc.path, k)
			}
		}
	}
}

func TestDiscoveryAndJWKS(t *testing.T) {
	e := newEnv(t)
	rec := e.do(http.MethodGet, "/idms/.well-known/openid-configuration", "192.0.2.10", "", "")
	var d map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"issuer": testIssuer, "authorization_endpoint": testIssuer + "/authorize",
		"token_endpoint": testIssuer + "/token", "jwks_uri": testIssuer + "/jwks",
	} {
		if d[k] != want {
			t.Errorf("%s = %v, want %s", k, d[k], want)
		}
	}
	if m, _ := json.Marshal(d["code_challenge_methods_supported"]); string(m) != `["S256"]` {
		t.Errorf("code_challenge_methods_supported %s", m)
	}

	rec = e.do(http.MethodGet, "/idms/jwks", "192.0.2.10", "", "")
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("jwks %s: %v", rec.Body, err)
	}
	k := set.Keys[0]
	if len(k) != 7 || k["kty"] != "EC" || k["crv"] != "P-256" || k["alg"] != "ES256" || k["use"] != "sig" || k["kid"] != testKid {
		t.Fatalf("jwk %v", k)
	}
	if _, private := k["d"]; private {
		t.Fatal("private key in the JWKS")
	}
	x, err1 := base64.RawURLEncoding.DecodeString(k["x"])
	y, err2 := base64.RawURLEncoding.DecodeString(k["y"])
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		t.Fatalf("x/y not 32-byte base64url")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil || !pub.Equal(&e.key.PublicKey) {
		t.Fatalf("jwks key is not the signing key: %v", err)
	}
	// the JWKS key verifies issued tokens
	verifier, challenge := pkcePair(t)
	tj := decodeToken(t, e.exchange(e.login("alice", alicePass, challenge), verifier, nil))
	v := NewVerifier(testIssuer, testAudience, map[string]*ecdsa.PublicKey{k["kid"]: pub}, e.clock.Now)
	if _, err := v.Verify(tj.AccessToken); err != nil {
		t.Fatalf("verify with the JWKS key: %v", err)
	}
}

func TestDefaultKidIsThumbprint(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	cfg := testConfig(t, clock, newKey(t))
	cfg.KeyID = ""
	i, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := cfg.SigningKey.PublicKey.Bytes()
	if i.kid != thumbprint(pub) || len(i.kid) != 43 {
		t.Fatalf("kid %q", i.kid)
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mod  func(*Config)
	}{
		{"http issuer", func(c *Config) { c.Issuer = "http://127.0.0.1:8443/idms" }},
		{"issuer with query", func(c *Config) { c.Issuer = testIssuer + "?a=b" }},
		{"issuer trailing slash", func(c *Config) { c.Issuer = testIssuer + "/" }},
		{"no audience", func(c *Config) { c.Audience = "" }},
		{"no key", func(c *Config) { c.SigningKey = nil }},
		{"P-384 key", func(c *Config) { c.SigningKey = p384 }},
		{"no clients", func(c *Config) { c.Clients = nil }},
		{"client id = audience", func(c *Config) { c.Clients[0].ID = testAudience }},
		{"relative redirect", func(c *Config) { c.Clients[0].RedirectURI = "/cb" }},
		{"redirect with fragment", func(c *Config) { c.Clients[0].RedirectURI = testRedirect + "#x" }},
		{"duplicate client", func(c *Config) { c.Clients[1] = c.Clients[0] }},
		{"duplicate user", func(c *Config) { c.Users[1].Username = "alice" }},
		{"duplicate mcptt id", func(c *Config) { c.Users[1].MCPTTID = aliceMCPTT }},
		{"mcptt id not sip", func(c *Config) { c.Users[0].MCPTTID = "001010100007488" }},
		{"username with space", func(c *Config) { c.Users[0].Username = "al ice" }},
		{"weak hash", func(c *Config) {
			c.Users[0].PasswordHash = "pbkdf2-sha256$10$AAAAAAAAAAAAAAAAAAAAAA$" + strings.Repeat("A", 43)
		}},
		{"plain password as hash", func(c *Config) { c.Users[0].PasswordHash = alicePass }},
		{"negative lifetime", func(c *Config) { c.TokenLifetime = -time.Second }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t, clock, newKey(t))
			tc.mod(&cfg)
			_, err := New(cfg)
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), alicePass) || strings.Contains(err.Error(), "pbkdf2-sha256$") {
				t.Fatalf("error leaks a secret: %v", err)
			}
		})
	}
}
