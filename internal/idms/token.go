// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// accessClaims is the access token: what the SIP edge believes about the caller.
type accessClaims struct {
	Iss      string `json:"iss"`
	Aud      string `json:"aud"`
	Sub      string `json:"sub"`
	MCPTTID  string `json:"mcptt_id"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Iat      int64  `json:"iat"`
	Nbf      int64  `json:"nbf"`
	Exp      int64  `json:"exp"`
	Jti      string `json:"jti"`
}

// idClaims is the OIDC id_token: for the app only (aud = its client_id, so the SIP edge refuses it).
type idClaims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	Azp      string `json:"azp"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
	AuthTime int64  `json:"auth_time"`
	Nonce    string `json:"nonce,omitempty"`
	MCPTTID  string `json:"mcptt_id"`
}

// token is POST /token: the authorization code grant of a public client with PKCE (RFC 6749 §4.1.3, RFC 7636 §4.5),
// and the refresh token grant (RFC 6749 §6) that keeps the app signed in.
func (i *IdMS) token(w http.ResponseWriter, r *http.Request) {
	v, status, desc := readForm(w, r)
	if desc != "" {
		writeOAuthError(w, status, "invalid_request", desc)
		return
	}
	switch gt := v.Get("grant_type"); gt {
	case "authorization_code":
	case "refresh_token":
		i.refreshGrant(w, v)
		return
	case "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "grant_type is required")
		return
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "authorization_code or refresh_token")
		return
	}
	clientID := v.Get("client_id")
	if _, ok := i.clients[clientID]; !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}
	code, verifier, redirectURI := v.Get("code"), v.Get("code_verifier"), v.Get("redirect_uri")
	if code == "" || len(code) > maxCodeLen || redirectURI == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code and redirect_uri are required")
		return
	}
	if !validVerifier(verifier) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code_verifier must be 43-128 unreserved characters")
		return
	}
	now := i.now()
	// take deletes the code whatever happens next: a code is good for one attempt only
	g, ok := i.codes.take(now, code)
	reason := ""
	switch {
	case !ok:
		reason = "unknown, expired or already used code"
	case g.clientID != clientID:
		reason = "code issued to another client"
	case g.redirectURI != redirectURI:
		reason = "redirect_uri differs from the authorization request"
	case !pkceMatch(verifier, g.challenge):
		reason = "code_verifier does not match code_challenge"
	}
	if reason != "" {
		i.logf("idms: token refused: %s user=%s", reason, mask(g.username))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired or already used authorization code")
		return
	}

	at, idt, err := i.mint(g, now)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	rt, err := i.refresh.issue(now, "", g.username, clientID, g.scope, g.authTime, time.Time{})
	if err != nil { // the sign-in still works; the app asks for the password when the access token ends
		i.logf("idms: no refresh token issued user=%s: %v", mask(g.username), err)
		rt = ""
	}
	i.logf("idms: token issued user=%s mcptt=%s client=%s", mask(g.username), mask(g.mcpttID), clientID)
	i.writeTokens(w, at, idt, rt, g.scope)
}

// refreshGrant is grant_type=refresh_token: a new access token, and a new refresh token in place of the used one.
// The user's current account decides the MCPTT ID; a deleted account ends the sign-in.
func (i *IdMS) refreshGrant(w http.ResponseWriter, v url.Values) {
	clientID := v.Get("client_id")
	if _, ok := i.clients[clientID]; !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}
	tok := v.Get("refresh_token")
	if tok == "" || len(tok) > maxCodeLen {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}
	now := i.now()
	rec, err := i.refresh.redeem(now, tok, clientID)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired or revoked refresh token")
		return
	}
	u, ok := i.currentUsers().byName[rec.Username]
	if !ok {
		i.refresh.revokeFamily(rec.Family)
		i.logf("idms: refresh refused: the account is gone user=%s", mask(rec.Username))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired or revoked refresh token")
		return
	}
	scope := rec.Scope
	if want := v.Get("scope"); want != "" { // a narrower scope may be asked for, never a wider one (RFC 6749 §6)
		for _, f := range strings.Fields(want) {
			if !hasScope(rec.Scope, f) {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope wider than the sign-in's")
				return
			}
		}
		scope = want
	}
	g := grant{clientID: clientID, username: u.Username, mcpttID: u.MCPTTID, scope: scope, authTime: rec.AuthTime}
	at, idt, err := i.mint(g, now)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	rt, err := i.refresh.issue(now, rec.Family, u.Username, clientID, rec.Scope, rec.AuthTime, rec.FamilyExpires)
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "try again later")
		return
	}
	i.logf("idms: token refreshed user=%s mcptt=%s client=%s", mask(u.Username), mask(u.MCPTTID), clientID)
	i.writeTokens(w, at, idt, rt, scope)
}

func (i *IdMS) writeTokens(w http.ResponseWriter, access, id, refresh, scope string) {
	body, err := json.Marshal(tokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(i.tokenLifetime / time.Second), Scope: scope,
		IDToken: id, RefreshToken: refresh,
	})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	_, _ = w.Write(body)
}

// mint signs the access token and, for the openid scope, the id_token.
func (i *IdMS) mint(g grant, now time.Time) (access, id string, err error) {
	jti, err := randomString(16)
	if err != nil {
		return "", "", err
	}
	exp := now.Add(i.tokenLifetime).Unix()
	hdr := jwtHeader{Alg: "ES256", Typ: "JWT", Kid: i.kid}
	access, err = signJWT(i.key, hdr, accessClaims{
		Iss: i.issuer, Aud: i.audience, Sub: g.username, MCPTTID: g.mcpttID, ClientID: g.clientID,
		Scope: g.scope, Iat: now.Unix(), Nbf: now.Unix(), Exp: exp, Jti: jti,
	})
	if err != nil || !hasScope(g.scope, ScopeOpenID) {
		return access, "", err
	}
	id, err = signJWT(i.key, hdr, idClaims{
		Iss: i.issuer, Sub: g.username, Aud: g.clientID, Azp: g.clientID, Iat: now.Unix(), Exp: exp,
		AuthTime: g.authTime.Unix(), Nonce: g.nonce, MCPTTID: g.mcpttID,
	})
	return access, id, err
}

func hasScope(scope, want string) bool {
	for _, f := range strings.Fields(scope) {
		if f == want {
			return true
		}
	}
	return false
}

// writeOAuthError answers an RFC 6749 §5.2 error. desc must be a fixed text, never request input.
func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	body, _ := json.Marshal(struct {
		Error       string `json:"error"`
		Description string `json:"error_description,omitempty"`
	}{code, desc})
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writePublicJSON answers a public document (discovery, JWKS); caches may keep it a few minutes.
func writePublicJSON(w http.ResponseWriter, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(body)
}
