// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package gms is TossiCore MCX's group management endpoint for its app: the role TS 24.481's group management server
// plays, as JSON over the IdMS's HTTPS listener rather than XCAP. A signed-in user gets the groups they are a member
// of, with their members, so a group made or changed with mcx-groups reaches the phones without a new app build.
package gms

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

// TokenVerifier checks an IdMS access token (*idms.Verifier is one).
type TokenVerifier interface {
	Verify(token string) (idms.Claims, error)
}

type groupJSON struct {
	URI     string   `json:"uri"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

// Handler serves GET <prefix>/groups. It answers only over TLS, only with a valid access token, and only with the
// groups the token's user belongs to (a member sees their fellow members, nobody else's groups). The answer has an
// ETag: a client that has the list already gets 304 Not Modified.
func Handler(prefix string, v TokenVerifier, groups *directory.Groups) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"/groups", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx"`)
			http.Error(w, "a Bearer access token is required", http.StatusUnauthorized)
			return
		}
		c, err := v.Verify(strings.TrimSpace(tok))
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx", error="invalid_token"`)
			http.Error(w, "the access token is not valid", http.StatusUnauthorized)
			return
		}
		mine := groups.Of(c.MCPTTID)
		doc := struct {
			Groups []groupJSON `json:"groups"`
		}{Groups: make([]groupJSON, 0, len(mine))}
		for _, g := range mine {
			name := g.Name
			if name == "" {
				name = g.ID
			}
			doc.Groups = append(doc.Groups, groupJSON{URI: g.ID, Name: name, Members: g.Members})
		}
		body, err := json.Marshal(doc)
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		etag := `"` + hex.EncodeToString(sum[:12]) + `"`
		h := w.Header()
		h.Set("ETag", etag)
		h.Set("Cache-Control", "no-store")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'")
		if r.TLS == nil {
			http.Error(w, "TLS required", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
