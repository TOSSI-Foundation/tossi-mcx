// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gms

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

type fakeVerifier map[string]string // token -> MCPTT ID

func (f fakeVerifier) Verify(tok string) (idms.Claims, error) {
	if id, ok := f[tok]; ok {
		return idms.Claims{MCPTTID: id, Expiry: time.Now().Add(time.Hour)}, nil
	}
	return idms.Claims{}, errors.New("bad token")
}

const (
	fire   = "sip:fire@x"
	police = "sip:police@x"
	u1     = "sip:1@x"
	u2     = "sip:2@x"
	u3     = "sip:3@x"
)

func get(h http.Handler, token, etag string, viaTLS bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://mcx/gms/groups", nil)
	if !viaTLS {
		r.TLS = nil
	} else if r.TLS == nil {
		r.TLS = &tls.ConnectionState{}
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		r.Header.Set("If-None-Match", etag)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A member gets their own groups (with members) and nobody else's; the ETag spares a list unchanged.
func TestAMemberGetsTheirGroupsOnly(t *testing.T) {
	groups, err := directory.NewGroups([]directory.Group{
		{ID: fire, Name: "Fire", Members: []string{u1, u2}},
		{ID: police, Name: "Police", Members: []string{u3}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := Handler("/gms", fakeVerifier{"t1": u1, "t3": u3}, groups)
	w := get(h, "t1", "", true)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	var doc struct {
		Groups []struct {
			URI, Name string
			Members   []string
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Groups) != 1 || doc.Groups[0].URI != fire || len(doc.Groups[0].Members) != 2 {
		t.Fatalf("groups of user 1: %s (%v)", w.Body, err)
	}
	etag := w.Header().Get("ETag")
	if w2 := get(h, "t1", etag, true); w2.Code != http.StatusNotModified {
		t.Fatalf("same list again: %d, want 304", w2.Code)
	}
	if err := groups.Replace([]directory.Group{{ID: fire, Name: "Fire", Members: []string{u1, u2, u3}}}); err != nil {
		t.Fatal(err)
	}
	if w3 := get(h, "t1", etag, true); w3.Code != 200 || w3.Header().Get("ETag") == etag {
		t.Fatalf("after a change: %d, the ETag must change", w3.Code)
	}
}

func TestRefusals(t *testing.T) {
	groups, _ := directory.NewGroups([]directory.Group{{ID: fire, Members: []string{u1}}})
	h := Handler("/gms", fakeVerifier{"t1": u1}, groups)
	if w := get(h, "", "", true); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := get(h, "forged", "", true); w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
	if w := get(h, "t1", "", false); w.Code != 403 {
		t.Fatalf("no TLS: %d", w.Code)
	}
}
