// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func validClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": "alice", "mcptt_id": aliceMCPTT, "client_id": testClient,
		"scope": fullScope, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "j1",
	}
}

func validHeader() map[string]any {
	return map[string]any{"alg": "ES256", "typ": "JWT", "kid": testKid}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64json(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64(b)
}

func TestVerifyRejectsTampering(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := newKey(t)
	pub, _ := key.PublicKey.Bytes()
	v := NewVerifier(testIssuer, testAudience, map[string]*ecdsa.PublicKey{testKid: &key.PublicKey}, func() time.Time { return now })

	sign := func(hdr, claims map[string]any) string {
		tok, err := signJWT(key, hdr, claims)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	withClaim := func(k string, val any) string {
		c := validClaims(now)
		if val == nil {
			delete(c, k)
		} else {
			c[k] = val
		}
		return sign(validHeader(), c)
	}
	withHeader := func(k string, val any) string {
		h := validHeader()
		if val == nil {
			delete(h, k)
		} else {
			h[k] = val
		}
		return sign(h, validClaims(now))
	}
	good := sign(validHeader(), validClaims(now))
	parts := strings.Split(good, ".")

	cases := []struct {
		name    string
		token   string
		ok      bool
		expired bool
	}{
		{"valid", good, true, false},
		{"aud as array", withClaim("aud", []string{"x", testAudience}), true, false},
		{"payload tampered", parts[0] + "." + b64json(t, func() map[string]any {
			c := validClaims(now)
			c["mcptt_id"] = bobMCPTT
			return c
		}()) + "." + parts[2], false, false},
		{"header tampered", b64json(t, map[string]any{"alg": "ES256", "typ": "JWT", "kid": testKid, "x": 1}) + "." + parts[1] + "." + parts[2], false, false},
		{"signature flipped", parts[0] + "." + parts[1] + "." + func() string {
			s, _ := base64.RawURLEncoding.DecodeString(parts[2])
			s[10] ^= 1
			return b64(s)
		}(), false, false},
		{"alg none", b64json(t, map[string]any{"alg": "none", "typ": "JWT", "kid": testKid}) + "." + parts[1] + ".", false, false},
		{"alg none with sig", b64json(t, map[string]any{"alg": "none", "typ": "JWT", "kid": testKid}) + "." + parts[1] + "." + parts[2], false, false},
		{"alg HS256 keyed with the public key", func() string {
			in := b64json(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": testKid}) + "." + parts[1]
			m := hmac.New(sha256.New, pub)
			m.Write([]byte(in))
			return in + "." + b64(m.Sum(nil))
		}(), false, false},
		{"alg es256 lowercase", withHeader("alg", "es256"), false, false},
		{"alg ES384", withHeader("alg", "ES384"), false, false},
		{"wrong kid", withHeader("kid", "k2"), false, false},
		{"no kid", withHeader("kid", nil), false, false},
		{"no typ", withHeader("typ", nil), false, false},
		{"typ at+jwt", withHeader("typ", "at+jwt"), false, false},
		{"crit header", withHeader("crit", []string{"exp"}), false, false},
		{"ASN.1 signature", func() string {
			in := parts[0] + "." + parts[1]
			sum := sha256.Sum256([]byte(in))
			der, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			return in + "." + b64(der)
		}(), false, false},
		{"signed by another key, same kid", func() string {
			tok, _ := signJWT(newKey(t), validHeader(), validClaims(now))
			return tok
		}(), false, false},
		{"wrong aud", withClaim("aud", "other-service"), false, false},
		{"aud is the client (id_token)", withClaim("aud", testClient), false, false},
		{"aud array without us", withClaim("aud", []string{"x", "y"}), false, false},
		{"wrong iss", withClaim("iss", "https://evil.example/idms"), false, false},
		{"iss with trailing slash", withClaim("iss", testIssuer+"/"), false, false},
		{"expired", withClaim("exp", now.Add(-31*time.Second).Unix()), false, true},
		{"expired within leeway", withClaim("exp", now.Add(-29*time.Second).Unix()), true, false},
		{"nbf in the future", withClaim("nbf", now.Add(31*time.Second).Unix()), false, false},
		{"nbf within leeway", withClaim("nbf", now.Add(29*time.Second).Unix()), true, false},
		{"iat in the future", withClaim("iat", now.Add(time.Minute).Unix()), false, false},
		{"exp as float", withClaim("exp", 1.8e9+0.5), false, false},
		{"no exp", withClaim("exp", nil), false, false},
		{"no nbf", withClaim("nbf", nil), false, false},
		{"no iat", withClaim("iat", nil), false, false},
		{"no sub", withClaim("sub", nil), false, false},
		{"empty sub", withClaim("sub", ""), false, false},
		{"no mcptt_id", withClaim("mcptt_id", nil), false, false},
		{"mcptt_id not sip", withClaim("mcptt_id", "tel:+1555"), false, false},
		{"no client_id", withClaim("client_id", nil), false, false},
		{"no jti", withClaim("jti", nil), false, false},
		{"no scope", withClaim("scope", nil), false, false},
		{"scope without mcptt", withClaim("scope", "openid"), false, false},
		{"two parts", parts[0] + "." + parts[1], false, false},
		{"four parts", good + ".x", false, false},
		{"padded base64", parts[0] + "=." + parts[1] + "." + parts[2], false, false},
		{"newline in signature", parts[0] + "." + parts[1] + "." + parts[2][:10] + "\n" + parts[2][10:], false, false},
		{"empty", "", false, false},
		{"too long", good + strings.Repeat("A", maxTokenLen), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := v.Verify(tc.token)
			if tc.ok {
				if err != nil || c.MCPTTID != aliceMCPTT {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted: %+v", c)
			}
			if !errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrTokenExpired) != tc.expired {
				t.Fatalf("error %v (expired=%v)", err, tc.expired)
			}
			if len(tc.token) > 20 && strings.Contains(err.Error(), tc.token[:20]) {
				t.Fatal("error quotes the token")
			}
		})
	}
}

func TestNewVerifierIgnoresBadKeys(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*ecdsa.PublicKey{"a": &p384.PublicKey, "b": nil, "": &newKey(t).PublicKey}
	v := NewVerifier(testIssuer, testAudience, keys, nil)
	if len(v.keys) != 0 {
		t.Fatalf("kept %d bad keys", len(v.keys))
	}
	// the verifier keeps its own copy of the map
	good := newKey(t)
	keys = map[string]*ecdsa.PublicKey{testKid: &good.PublicKey}
	v = NewVerifier(testIssuer, testAudience, keys, nil)
	delete(keys, testKid)
	tok, _ := signJWT(good, validHeader(), validClaims(time.Now()))
	if _, err := v.Verify(tok); err != nil {
		t.Fatalf("verify after the caller changed its map: %v", err)
	}
}
