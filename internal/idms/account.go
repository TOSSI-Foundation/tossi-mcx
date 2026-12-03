// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MinPasswordRunes is the shortest password the IdMS accepts for a new password (here and in mcx-users).
const MinPasswordRunes = 8

// CheckNewPassword says why a new password is refused, or "" when it is fine.
func CheckNewPassword(pw string) string {
	switch {
	case !utf8.ValidString(pw):
		return "the password must be valid UTF-8"
	case utf8.RuneCountInString(pw) < MinPasswordRunes:
		return "the password must have at least " + strconv.Itoa(MinPasswordRunes) + " characters"
	case len(pw) > MaxPasswordLen:
		return "the password is too long"
	}
	return ""
}

// passwordChange is POST /password: a signed-in user sets a new password. It needs the user's access token
// (Authorization: Bearer) and the current password (form current_password, new_password): a stolen phone with a
// live token cannot change the password alone. Wrong current passwords count towards the login lockout. Afterwards
// every refresh token of the user is revoked, so other phones must sign in with the new password; their access tokens
// still work until they expire (at most the token lifetime).
func (i *IdMS) passwordChange(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "a Bearer access token is required")
		return
	}
	claims, err := i.verifier.Verify(strings.TrimSpace(tok))
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx", error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "the access token is not valid")
		return
	}
	v, status, desc := readForm(w, r)
	if desc != "" {
		writeOAuthError(w, status, "invalid_request", desc)
		return
	}
	current, next := v.Get("current_password"), v.Get("new_password")
	if current == "" || next == "" || len(current) > MaxPasswordLen {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "current_password and new_password are required")
		return
	}
	if why := CheckNewPassword(next); why != "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", why)
		return
	}
	if subtle.ConstantTimeCompare([]byte(current), []byte(next)) == 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "the new password must differ from the current one")
		return
	}

	username, ip := claims.Subject, clientIP(r)
	userKey, ipKey := "u\x00"+username, "i\x00"+ip
	if ok, wait := i.locks.begin(i.now(), userKey, ipKey); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many failed attempts, try again later")
		return
	}
	if _, ok := i.authenticate(r.Context(), username, current); !ok {
		i.logf("idms: password change refused: wrong current password user=%s ip=%s", mask(username), ip)
		writeOAuthError(w, http.StatusUnauthorized, "access_denied", "the current password is wrong")
		return
	}
	i.locks.succeeded(userKey, ipKey)

	hash, err := HashPassword(next)
	if err == nil {
		err = i.changePassword(username, hash)
	}
	if err != nil {
		i.logf("idms: password change failed user=%s: %v", mask(username), err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	n := i.refresh.revokeUser(username)
	i.logf("idms: password changed user=%s other_sign_ins_ended=%d", mask(username), n)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
