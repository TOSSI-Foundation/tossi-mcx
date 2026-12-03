// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"net/url"
	"strings"
	"testing"
	"time"
)

// FuzzVerify: no input panics the verifier, and nothing but the one token really signed verifies (a changed byte of
// a good token never does).
func FuzzVerify(f *testing.F) {
	now := time.Unix(1_800_000_000, 0)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	good, err := signJWT(key, validHeader(), validClaims(now))
	if err != nil {
		f.Fatal(err)
	}
	v := NewVerifier(testIssuer, testAudience, map[string]*ecdsa.PublicKey{testKid: &key.PublicKey}, func() time.Time { return now })
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add(strings.Replace(good, ".", "..", 1))
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, tok string) {
		c, err := v.Verify(tok)
		if err == nil && tok != good {
			t.Fatalf("a token that was not signed verified: %q -> %+v", tok, c)
		}
	})
}

// FuzzParseHash: no users-file hash panics the parser or CheckPassword.
func FuzzParseHash(f *testing.F) {
	h, err := hashPassword("pw-for-fuzz", testIter)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(h)
	f.Add("pbkdf2-sha256$1000$$")
	f.Add("pbkdf2-sha256$999999999$AAAA$AAAA")
	f.Add("$$$")
	f.Fuzz(func(t *testing.T, s string) {
		iter, _, _, err := parseHash(s)
		if err == nil && (iter < minIterations || iter > maxIterations) {
			t.Fatalf("iterations %d accepted", iter)
		}
		if err == nil && iter > 100*testIter {
			return // a valid but slow hash: CheckPassword would only cost time
		}
		_ = CheckPassword(s, "pw-for-fuzz")
	})
}

// FuzzAuthorize: no form body panics POST /authorize or POST /token, and a 302 only ever goes to the registered
// redirect URI.
func FuzzAuthorize(f *testing.F) {
	_, challenge := pkcePairF(f)
	f.Add(authParams(challenge, "alice", alicePass).Encode())
	f.Add(authParams(challenge, "alice", "wrong").Encode())
	f.Add("client_id=tossi-mcx-android&redirect_uri=https://evil.example/&state=x")
	f.Add("grant_type=authorization_code&code=x&redirect_uri=org.tossi.mcx:/oauth2redirect&client_id=tossi-mcx-android&code_verifier=" +
		strings.Repeat("a", 43))
	f.Fuzz(func(t *testing.T, body string) {
		e := newEnv(t)
		for _, path := range []string{"/idms/authorize", "/idms/token"} {
			rec := e.do("POST", path, "10.0.0.1:1234", "application/x-www-form-urlencoded", body)
			if rec.Code == 302 {
				loc := rec.Header().Get("Location")
				if !strings.HasPrefix(loc, testRedirect+"?") && !strings.HasPrefix(loc, otherRedir+"?") {
					t.Fatalf("302 to %q", loc)
				}
				if _, err := url.Parse(loc); err != nil {
					t.Fatalf("302 to an unreadable Location: %v", err)
				}
			}
		}
	})
}

func pkcePairF(f *testing.F) (verifier, challenge string) {
	f.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		f.Fatal(err)
	}
	verifier = b64(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, b64(sum[:])
}
