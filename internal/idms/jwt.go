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
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Every Verify error wraps ErrInvalidToken; an expired token's error also wraps ErrTokenExpired. The texts never
// contain the token.
var (
	ErrInvalidToken = errors.New("idms: invalid token")
	ErrTokenExpired = errors.New("idms: token expired")
)

const maxTokenLen = 8 << 10

// Claims is what a verified access token says.
type Claims struct {
	Subject  string    // sub: the IdMS username
	MCPTTID  string    // mcptt_id: the caller's MCPTT ID (SIP URI); the only identity the SIP edge believes
	ClientID string    // client_id: the app the token was issued to
	Scope    string    // scope, space separated; always holds ScopeMCPTT
	ID       string    // jti
	Expiry   time.Time // exp
}

// HasScope reports whether the token grants scope s.
func (c Claims) HasScope(s string) bool { return hasScope(c.Scope, s) }

// Verifier checks access tokens: JWS compact, alg exactly ES256 with a raw 64-byte r||s signature, a known kid,
// iss and aud exact, exp/nbf/iat within Leeway, every claim present, the MCPTT scope granted. It is safe for many
// goroutines at once.
type Verifier struct {
	issuer, audience string
	keys             map[string]*ecdsa.PublicKey // kid -> key; a private copy
	now              func() time.Time
}

// NewVerifier makes a Verifier for tokens from issuer for audience, signed by one of keys (kid -> P-256 public key;
// other curves are ignored). now nil = time.Now.
func NewVerifier(issuer, audience string, keys map[string]*ecdsa.PublicKey, now func() time.Time) *Verifier {
	v := &Verifier{issuer: issuer, audience: audience, keys: make(map[string]*ecdsa.PublicKey, len(keys)), now: now}
	for kid, k := range keys {
		if kid != "" && k != nil && k.Curve == elliptic.P256() {
			v.keys[kid] = k
		}
	}
	if v.now == nil {
		v.now = time.Now
	}
	return v
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

func invalid(why string) error { return fmt.Errorf("%w: %s", ErrInvalidToken, why) }

// Verify checks token and returns its claims.
func (v *Verifier) Verify(token string) (Claims, error) {
	if token == "" || len(token) > maxTokenLen {
		return Claims{}, invalid("empty or too long")
	}
	h64, rest, ok1 := strings.Cut(token, ".")
	p64, s64, ok2 := strings.Cut(rest, ".")
	if !ok1 || !ok2 || strings.Contains(s64, ".") {
		return Claims{}, invalid("not a JWS compact serialization")
	}

	hb, err := b64urlDecode(h64)
	if err != nil {
		return Claims{}, invalid("header encoding")
	}
	var hdr struct {
		Alg  string          `json:"alg"`
		Typ  string          `json:"typ"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if json.Unmarshal(hb, &hdr) != nil {
		return Claims{}, invalid("header JSON")
	}
	if hdr.Alg != "ES256" {
		return Claims{}, invalid("alg must be ES256")
	}
	if hdr.Typ != "JWT" {
		return Claims{}, invalid("typ must be JWT")
	}
	if hdr.Crit != nil {
		return Claims{}, invalid("crit header not supported")
	}
	key := v.keys[hdr.Kid]
	if key == nil {
		return Claims{}, invalid("unknown kid")
	}
	sig, err := b64urlDecode(s64)
	if err != nil || len(sig) != 64 {
		return Claims{}, invalid("signature must be 64 bytes r||s")
	}
	sum := sha256.Sum256([]byte(token[:len(h64)+1+len(p64)]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, sum[:], r, s) {
		return Claims{}, invalid("bad signature")
	}

	pb, err := b64urlDecode(p64)
	if err != nil {
		return Claims{}, invalid("payload encoding")
	}
	var c struct {
		Iss      *string         `json:"iss"`
		Aud      json.RawMessage `json:"aud"`
		Sub      *string         `json:"sub"`
		MCPTTID  *string         `json:"mcptt_id"`
		ClientID *string         `json:"client_id"`
		Scope    *string         `json:"scope"`
		Iat      *int64          `json:"iat"`
		Nbf      *int64          `json:"nbf"`
		Exp      *int64          `json:"exp"`
		Jti      *string         `json:"jti"`
	}
	if json.Unmarshal(pb, &c) != nil {
		return Claims{}, invalid("claims JSON")
	}
	if c.Iss == nil || c.Aud == nil || c.Sub == nil || c.MCPTTID == nil || c.ClientID == nil || c.Scope == nil ||
		c.Iat == nil || c.Nbf == nil || c.Exp == nil || c.Jti == nil ||
		*c.Sub == "" || *c.ClientID == "" || *c.Jti == "" {
		return Claims{}, invalid("missing claim")
	}
	if *c.Iss != v.issuer {
		return Claims{}, invalid("wrong iss")
	}
	if !audienceHas(c.Aud, v.audience) {
		return Claims{}, invalid("wrong aud")
	}
	now := v.now()
	exp := time.Unix(*c.Exp, 0)
	if !now.Before(exp.Add(Leeway)) {
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, ErrTokenExpired)
	}
	if now.Add(Leeway).Before(time.Unix(*c.Nbf, 0)) {
		return Claims{}, invalid("not yet valid")
	}
	if now.Add(Leeway).Before(time.Unix(*c.Iat, 0)) {
		return Claims{}, invalid("issued in the future")
	}
	if !hasScope(*c.Scope, ScopeMCPTT) {
		return Claims{}, invalid("scope lacks " + ScopeMCPTT)
	}
	if !strings.HasPrefix(*c.MCPTTID, "sip:") || len(*c.MCPTTID) < 5 {
		return Claims{}, invalid("mcptt_id is not a sip: URI")
	}
	return Claims{Subject: *c.Sub, MCPTTID: *c.MCPTTID, ClientID: *c.ClientID, Scope: *c.Scope, ID: *c.Jti, Expiry: exp}, nil
}

// audienceHas: aud is a string equal to want, or an array holding want (RFC 7519 §4.1.3).
func audienceHas(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	for _, a := range many {
		if a == want {
			return true
		}
	}
	return false
}

// signJWT makes a JWS compact token signed with ES256: the signature is raw r||s, 32 bytes each (RFC 7518 §3.4).
func signJWT(key *ecdsa.PrivateKey, header, claims any) (string, error) {
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// b64urlDecode decodes base64url without padding, strictly: only the 64 alphabet characters (the stdlib decoder
// would skip CR and LF), zero trailing bits.
func b64urlDecode(s string) ([]byte, error) {
	for n := 0; n < len(s); n++ {
		c := s[n]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errors.New("not base64url")
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// thumbprint is the RFC 7638 JWK thumbprint of a P-256 public key given as an uncompressed point.
func thumbprint(pub []byte) string {
	x := base64.RawURLEncoding.EncodeToString(pub[1:33])
	y := base64.RawURLEncoding.EncodeToString(pub[33:65])
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// jwksDoc is the JWK Set (RFC 7517) with the public signing key only.
func jwksDoc(pub []byte, kid string) ([]byte, error) {
	if len(pub) != 65 || pub[0] != 4 {
		return nil, errors.New("idms: signing key: not an uncompressed P-256 point")
	}
	type jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
		Use string `json:"use"`
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	return json.Marshal(struct {
		Keys []jwk `json:"keys"`
	}{[]jwk{{
		Kty: "EC", Crv: "P-256", Use: "sig", Alg: "ES256", Kid: kid,
		X: base64.RawURLEncoding.EncodeToString(pub[1:33]), Y: base64.RawURLEncoding.EncodeToString(pub[33:65]),
	}}})
}
