// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// signIn logs user in and exchanges the code: the token answer.
func (e *env) signIn(user, pass string) tokenJSON {
	e.t.Helper()
	verifier, challenge := pkcePair(e.t)
	return decodeToken(e.t, e.exchange(e.login(user, pass, challenge), verifier, nil))
}

func (e *env) refresh(rt, client string) *http.Response {
	e.t.Helper()
	rec := e.postForm("/idms/token", "192.0.2.10", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {client},
	})
	return rec.Result()
}

func (e *env) refreshOK(rt string) tokenJSON {
	e.t.Helper()
	rec := e.postForm("/idms/token", "192.0.2.10", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {testClient},
	})
	return decodeToken(e.t, rec)
}

func (e *env) refreshFails(rt, client string) {
	e.t.Helper()
	rec := e.postForm("/idms/token", "192.0.2.10", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {client},
	})
	if rec.Code != http.StatusBadRequest || oauthError(e.t, rec) != "invalid_grant" {
		e.t.Fatalf("refresh: status %d %s, want 400 invalid_grant", rec.Code, rec.Body)
	}
}

// A sign-in keeps the app signed in: each refresh gives a new access token and a new refresh token, the old one
// is spent.
func TestRefreshTokensRotate(t *testing.T) {
	e := newEnv(t)
	tj := e.signIn("alice", alicePass)
	if tj.RefreshToken == "" {
		t.Fatal("no refresh token with the sign-in")
	}
	e.clock.Advance(50 * time.Minute)
	next := e.refreshOK(tj.RefreshToken)
	if next.RefreshToken == "" || next.RefreshToken == tj.RefreshToken || next.AccessToken == tj.AccessToken {
		t.Fatal("refresh did not rotate both tokens")
	}
	c, err := e.idms.Verifier().Verify(next.AccessToken)
	if err != nil || c.MCPTTID != aliceMCPTT || c.Subject != "alice" {
		t.Fatalf("refreshed access token: %+v %v", c, err)
	}
	if !strings.Contains(next.Scope, ScopeMCPTT) {
		t.Fatalf("scope %q", next.Scope)
	}
}

// A spent refresh token presented again means a copy exists: the whole sign-in ends, the newest token included.
func TestARefreshTokenUsedTwiceRevokesTheSignIn(t *testing.T) {
	e := newEnv(t)
	first := e.signIn("alice", alicePass).RefreshToken
	second := e.refreshOK(first).RefreshToken
	e.refreshFails(first, testClient)  // the copy
	e.refreshFails(second, testClient) // and the user's own newest token with it
	// another sign-in of the same user is not touched
	other := e.signIn("alice", alicePass).RefreshToken
	e.refreshOK(other)
}

func TestARefreshTokenWorksOnlyForItsClient(t *testing.T) {
	e := newEnv(t)
	rt := e.signIn("alice", alicePass).RefreshToken
	e.refreshFails(rt, otherClient)
	e.refreshFails(rt, testClient) // presented by another client: revoked for its own too
	if res := e.refresh("x", "nobody"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown client: %d, want 401", res.StatusCode)
	}
}

func TestRefreshTokensExpire(t *testing.T) {
	e := newEnv(t)
	rt := e.signIn("alice", alicePass).RefreshToken
	e.clock.Advance(DefaultRefreshLifetime + time.Second)
	e.refreshFails(rt, testClient)

	// used every 29 days, a sign-in still ends DefaultRefreshMaxLifetime after it began
	rt = e.signIn("alice", alicePass).RefreshToken
	start := e.clock.Now()
	for e.clock.Now().Sub(start)+29*24*time.Hour < DefaultRefreshMaxLifetime {
		e.clock.Advance(29 * 24 * time.Hour)
		rt = e.refreshOK(rt).RefreshToken
	}
	e.clock.Advance(DefaultRefreshMaxLifetime - e.clock.Now().Sub(start) + time.Second)
	e.refreshFails(rt, testClient)
}

func TestRefreshCannotWidenTheScope(t *testing.T) {
	e := newEnv(t)
	rt := e.signIn("alice", alicePass).RefreshToken
	rec := e.postForm("/idms/token", "192.0.2.10", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {testClient}, "scope": {"openid admin"},
	})
	if rec.Code != http.StatusBadRequest || oauthError(t, rec) != "invalid_scope" {
		t.Fatalf("wider scope: %d %s", rec.Code, rec.Body)
	}
}

// fileEnv is an IdMS whose users come from a file (as in production).
func fileEnv(t *testing.T, refreshFile string, users ...User) (*env, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users.yaml")
	if err := SaveUsersFile(path, users); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	key := newKey(t)
	cfg := testConfig(t, clock, key)
	cfg.Users, cfg.UsersFile, cfg.RefreshFile = nil, path, refreshFile
	i, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, idms: i, h: i.Handler(), clock: clock, key: key}, path
}

// An account added to the users file (mcx-users) can sign in a few seconds later, without a restart; a file that
// no longer loads leaves the accounts as they were.
func TestTheUsersFileIsReadAgainWhenItChanges(t *testing.T) {
	alice := User{Username: "alice", MCPTTID: aliceMCPTT, PasswordHash: mustHash(t, alicePass)}
	bob := User{Username: "bob", MCPTTID: bobMCPTT, PasswordHash: mustHash(t, bobPass)}
	e, path := fileEnv(t, "", alice)
	verifier, challenge := pkcePair(t)
	if rec := e.postForm("/idms/authorize", "192.0.2.10", authParams(challenge, "bob", bobPass)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bob before he exists: %d", rec.Code)
	}
	if err := SaveUsersFile(path, []User{alice, bob}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(usersCheckEvery + time.Second)
	decodeToken(t, e.exchange(e.login("bob", bobPass, challenge), verifier, nil))

	if err := os.WriteFile(path, []byte("users: [this is not: valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(usersCheckEvery + time.Second)
	e.signIn("alice", alicePass) // the broken file is refused, the accounts stay
	e.signIn("bob", bobPass)
}

// A deleted account cannot stay signed in through its refresh token.
func TestARefreshTokenOfADeletedAccountIsRefused(t *testing.T) {
	alice := User{Username: "alice", MCPTTID: aliceMCPTT, PasswordHash: mustHash(t, alicePass)}
	bob := User{Username: "bob", MCPTTID: bobMCPTT, PasswordHash: mustHash(t, bobPass)}
	e, path := fileEnv(t, "", alice, bob)
	rt := e.signIn("bob", bobPass).RefreshToken
	if err := SaveUsersFile(path, []User{alice}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(usersCheckEvery + time.Second)
	e.refreshFails(rt, testClient)
}

func (e *env) changePassword(access, current, next string) *http.Response {
	e.t.Helper()
	req := url.Values{"current_password": {current}, "new_password": {next}}
	r := e.postFormAuth("/idms/password", access, req)
	return r
}

func (e *env) postFormAuth(path, access string, v url.Values) *http.Response {
	e.t.Helper()
	rec := e.doAuth(path, access, v.Encode())
	return rec.Result()
}

// A signed-in user changes their password: the old one stops working, the new one works, the users file holds the
// new hash, and every other sign-in (refresh token) of the user ends.
func TestPasswordChange(t *testing.T) {
	alice := User{Username: "alice", MCPTTID: aliceMCPTT, PasswordHash: mustHash(t, alicePass)}
	e, path := fileEnv(t, "", alice)
	phone1 := e.signIn("alice", alicePass)
	phone2 := e.signIn("alice", alicePass)

	if res := e.changePassword(phone1.AccessToken, alicePass, "short"); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("short new password: %d", res.StatusCode)
	}
	if res := e.changePassword(phone1.AccessToken, "wrong-password", "brand-new-pass"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong current password: %d", res.StatusCode)
	}
	if res := e.changePassword("not-a-token", alicePass, "brand-new-pass"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", res.StatusCode)
	}
	if res := e.changePassword(phone1.AccessToken, alicePass, alicePass); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("same password: %d", res.StatusCode)
	}
	if res := e.changePassword(phone1.AccessToken, alicePass, "brand-new-pass"); res.StatusCode != http.StatusNoContent {
		t.Fatalf("change: %d", res.StatusCode)
	}

	_, challenge := pkcePair(t)
	if rec := e.postForm("/idms/authorize", "192.0.2.11", authParams(challenge, "alice", alicePass)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old password after the change: %d", rec.Code)
	}
	e.signIn("alice", "brand-new-pass")
	e.refreshFails(phone2.RefreshToken, testClient) // the other phone must sign in again
	e.refreshFails(phone1.RefreshToken, testClient)

	users, err := LoadUsersFile(path)
	if err != nil || len(users) != 1 || !CheckPassword(users[0].PasswordHash, "brand-new-pass") {
		t.Fatalf("users file after the change: %v %v", users, err)
	}
}

// The refresh table survives a restart, and its file holds hashes only, never a usable token.
func TestRefreshTokensSurviveARestart(t *testing.T) {
	alice := User{Username: "alice", MCPTTID: aliceMCPTT, PasswordHash: mustHash(t, alicePass)}
	rf := filepath.Join(t.TempDir(), "refresh.json")
	e, path := fileEnv(t, rf, alice)
	rt := e.signIn("alice", alicePass).RefreshToken

	b, err := os.ReadFile(rf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), rt) {
		t.Fatal("the refresh file holds the token itself")
	}
	if st, _ := os.Stat(rf); st.Mode().Perm() != 0o600 {
		t.Fatalf("refresh file mode %04o", st.Mode().Perm())
	}

	cfg := testConfig(t, e.clock, e.key)
	cfg.Users, cfg.UsersFile, cfg.RefreshFile = nil, path, rf
	restarted, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e2 := &env{t: t, idms: restarted, h: restarted.Handler(), clock: e.clock, key: e.key}
	e2.refreshOK(rt)
}

func TestCheckNewPassword(t *testing.T) {
	for pw, ok := range map[string]bool{"": false, "1234567": false, "12345678": true, "\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8": false,
		strings.Repeat("a", MaxPasswordLen+1): false} {
		if got := CheckNewPassword(pw) == ""; got != ok {
			t.Errorf("CheckNewPassword(%q...) ok=%v, want %v", pw[:min(len(pw), 10)], got, ok)
		}
	}
}

// An administrator's password reset (mcx-users passwd: the users file changes) ends the account's sign-ins too.
func TestAPasswordResetInTheFileEndsTheSignIns(t *testing.T) {
	alice := User{Username: "alice", MCPTTID: aliceMCPTT, PasswordHash: mustHash(t, alicePass)}
	bob := User{Username: "bob", MCPTTID: bobMCPTT, PasswordHash: mustHash(t, bobPass)}
	e, path := fileEnv(t, "", alice, bob)
	aliceRT := e.signIn("alice", alicePass).RefreshToken
	bobRT := e.signIn("bob", bobPass).RefreshToken
	alice.PasswordHash = mustHash(t, "reset-by-admin")
	if err := SaveUsersFile(path, []User{alice, bob}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(usersCheckEvery + time.Second)
	e.signIn("alice", "reset-by-admin") // triggers the reload
	e.refreshFails(aliceRT, testClient)
	e.refreshOK(bobRT) // bob's account did not change
}
