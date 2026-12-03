// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"strings"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
	"github.com/emiago/sipgo/sip"
)

// Claims is a verified access token's claims. The edge reads MCPTTID (the caller of every request on the flow), Scope
// (must hold MCPTTScope) and Expiry (no binding outlives it).
type Claims = idms.Claims

// TokenVerifier checks an access token's signature, issuer, audience and times (TS 33.180 §5.2: the IdMS's access
// token presented to the MC server) and returns its claims. *idms.Verifier is one.
type TokenVerifier interface {
	Verify(token string) (Claims, error)
}

var _ TokenVerifier = (*idms.Verifier)(nil)

// VerifierFunc adapts a function to TokenVerifier.
type VerifierFunc func(token string) (Claims, error)

// Verify calls f.
func (f VerifierFunc) Verify(token string) (Claims, error) { return f(token) }

// MCPTTScope is the scope a token must carry to be served by the MCPTT server (TS 24.482 §9.3).
const MCPTTScope = "3gpp:mcptt:ptt_server"

// realm is the RFC 8898 realm of the Bearer challenge.
const realm = "tossi-mcx"

// maxTokenLen bounds what is handed to the verifier: a TossiCore IdMS JWT is under 1 KB.
const maxTokenLen = 8192

// bearerToken returns the token of the request's "Authorization: Bearer <token>" (RFC 8898 §2.2), and whether the
// request carried an Authorization header at all.
func bearerToken(req *sip.Request) (token string, given bool) {
	for _, h := range req.GetHeaders("Authorization") {
		given = true
		scheme, rest, ok := strings.Cut(strings.TrimSpace(h.Value()), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		if t := strings.TrimSpace(rest); t != "" && len(t) <= maxTokenLen && !strings.ContainsAny(t, " \t,") {
			return t, true
		}
	}
	return "", given
}

// hasScope says whether the space-separated scope list holds want.
func hasScope(scopes, want string) bool {
	for _, s := range strings.Fields(scopes) {
		if s == want {
			return true
		}
	}
	return false
}

// challenge is the WWW-Authenticate value of a 401 (RFC 8898 §2.3, RFC 6750 §3): error="invalid_token" only when a
// token was given.
func challenge(tokenGiven bool) string {
	if tokenGiven {
		return `Bearer realm="` + realm + `", error="invalid_token"`
	}
	return `Bearer realm="` + realm + `"`
}
