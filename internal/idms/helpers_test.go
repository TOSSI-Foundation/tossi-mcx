// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testIssuer   = "https://127.0.0.1:8443/idms"
	testAudience = "tossi-mcx"
	testClient   = "tossi-mcx-android"
	testRedirect = "org.tossi.mcx:/oauth2redirect"
	otherClient  = "other-app"
	otherRedir   = "org.tossi.other:/cb"
	testKid      = "k1"
	alicePass    = "alice-correct-horse"
	bobPass      = "bob-battery-staple"
	aliceMCPTT   = "sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org"
	bobMCPTT     = "sip:001010100007489@ims.mnc001.mcc001.3gppnetwork.org"
	testIter     = 1000 // tests only; production refuses fewer than DefaultIterations
	fullScope    = "openid 3gpp:mcptt:ptt_server"
)

func TestMain(m *testing.M) {
	minIterations = testIter
	os.Exit(m.Run())
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	idms  *IdMS
	h     http.Handler
	clock *fakeClock
	key   *ecdsa.PrivateKey

	lastChallenge string // set by a test case that needs it
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := hashPassword(pw, testIter)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func testConfig(t *testing.T, clock *fakeClock, key *ecdsa.PrivateKey) Config {
	return Config{
		Issuer: testIssuer, Audience: testAudience, SigningKey: key, KeyID: testKid,
		Clients: []Client{{ID: testClient, RedirectURI: testRedirect}, {ID: otherClient, RedirectURI: otherRedir}},
		Users: []User{
			{Username: "alice", MCPTTID: aliceMCPTT, PasswordHash: mustHash(t, alicePass)},
			{Username: "bob", MCPTTID: bobMCPTT, PasswordHash: mustHash(t, bobPass)},
		},
		Now: clock.Now,
	}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	key := newKey(t)
	i, err := New(testConfig(t, clock, key))
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, idms: i, h: i.Handler(), clock: clock, key: key}
}

// pkcePair is a fresh RFC 7636 verifier and its S256 challenge.
func pkcePair(t *testing.T) (verifier, challenge string) {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func authParams(challenge, user, pass string) url.Values {
	return url.Values{
		"response_type": {"code"}, "client_id": {testClient}, "redirect_uri": {testRedirect},
		"scope": {fullScope}, "state": {"st-42"}, "code_challenge": {challenge},
		"code_challenge_method": {"S256"}, "username": {user}, "password": {pass},
	}
}

// do sends one request over "TLS" (an https target sets req.TLS) from ip.
func (e *env) do(method, path, ip, contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://127.0.0.1:8443"+path, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.RemoteAddr = ip + ":40000"
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// doAuth posts a form with Authorization: Bearer access.
func (e *env) doAuth(path, access, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:8443"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+access)
	req.RemoteAddr = "192.0.2.10:40000"
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) postForm(path, ip string, v url.Values) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, path, ip, "application/x-www-form-urlencoded", v.Encode())
}

// location parses a 302's Location query.
func location(t *testing.T, rec *httptest.ResponseRecorder) (string, url.Values) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d, want 302; body %s", rec.Code, rec.Body)
	}
	loc := rec.Header().Get("Location")
	base, query, _ := strings.Cut(loc, "?")
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatalf("bad Location query: %v", err)
	}
	return base, q
}

// login runs POST /authorize and returns the code.
func (e *env) login(user, pass, challenge string) string {
	e.t.Helper()
	rec := e.postForm("/idms/authorize", "192.0.2.10", authParams(challenge, user, pass))
	base, q := location(e.t, rec)
	if base != testRedirect || q.Get("state") != "st-42" || q.Get("code") == "" || q.Get("iss") != testIssuer {
		e.t.Fatalf("bad redirect %s ? %v", base, q)
	}
	return q.Get("code")
}

func (e *env) exchange(code, verifier string, mod func(url.Values)) *httptest.ResponseRecorder {
	v := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirect},
		"client_id": {testClient}, "code_verifier": {verifier},
	}
	if mod != nil {
		mod(v)
	}
	return e.postForm("/idms/token", "192.0.2.10", v)
}

// oauthError decodes an RFC 6749 JSON error.
func oauthError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("not a JSON error (%d): %s", rec.Code, rec.Body)
	}
	return e.Error
}
