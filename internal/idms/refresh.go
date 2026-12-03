// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

// Refresh tokens keep the app signed in (RFC 6749 §6) without the password, under the rules of RFC 9700 §4.14 for
// public clients:
//   - a refresh token is 32 random bytes; only its SHA-256 is kept, in memory and in a 0600 file, so the file is no
//     use to whoever reads it;
//   - each token works once: redeeming it gives a new token of the same sign-in (its family) and marks the old one
//     used;
//   - a used token presented again means someone copied it: the whole family is revoked, the thief's and the user's
//     tokens alike, and the user signs in again;
//   - a family lives at most RefreshMaxLifetime from the sign-in, and a token RefreshLifetime from its issue;
//   - a token belongs to its client_id, and all of a user's families end when their password changes.
const (
	DefaultRefreshLifetime    = 30 * 24 * time.Hour
	DefaultRefreshMaxLifetime = 90 * 24 * time.Hour
	maxRefreshTokens          = 100000
)

var (
	errRefreshInvalid = errors.New("unknown, expired or revoked refresh token")
	errRefreshReused  = errors.New("refresh token used twice: the sign-in is revoked")
	errRefreshFull    = errors.New("refresh token table full")
)

type refreshRecord struct {
	Family        string    `json:"family"`
	Username      string    `json:"user"`
	ClientID      string    `json:"client"`
	Scope         string    `json:"scope"`
	AuthTime      time.Time `json:"authTime"`
	Expires       time.Time `json:"expires"`
	FamilyExpires time.Time `json:"familyExpires"`
	Used          bool      `json:"used"`
}

type refreshStore struct {
	mu            sync.Mutex
	recs          map[string]*refreshRecord // hex SHA-256 of the token -> record
	file          string                    // "" = memory only (a restart signs everyone out)
	life, maxLife time.Duration
	max           int
	logf          func(string, ...any)
}

func newRefreshStore(file string, life, maxLife time.Duration, now time.Time, logf func(string, ...any)) (*refreshStore, error) {
	s := &refreshStore{recs: map[string]*refreshRecord{}, file: file, life: life, maxLife: maxLife, max: maxRefreshTokens, logf: logf}
	if file == "" {
		return s, nil
	}
	b, err := readPrivateFile(file, 64<<20)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &s.recs); err != nil {
			return nil, errors.New("idms: refresh token file is not valid JSON")
		}
	}
	s.pruneLocked(now)
	return s, nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// issue makes a refresh token: of a new family when family is "", else the next of that family.
func (s *refreshStore) issue(now time.Time, family, username, clientID, scope string, authTime, familyExpires time.Time) (string, error) {
	tok, err := randomString(32)
	if err != nil {
		return "", err
	}
	if family == "" {
		if family, err = randomString(16); err != nil {
			return "", err
		}
		familyExpires = now.Add(s.maxLife)
	}
	exp := now.Add(s.life)
	if exp.After(familyExpires) {
		exp = familyExpires
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recs) >= s.max {
		s.pruneLocked(now)
		if len(s.recs) >= s.max {
			return "", errRefreshFull
		}
	}
	s.recs[tokenHash(tok)] = &refreshRecord{Family: family, Username: username, ClientID: clientID, Scope: scope,
		AuthTime: authTime, Expires: exp, FamilyExpires: familyExpires}
	s.saveLocked()
	return tok, nil
}

// redeem uses up a refresh token of clientID and returns its record. A token used before revokes its family.
func (s *refreshStore) redeem(now time.Time, token, clientID string) (refreshRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := tokenHash(token)
	rec := s.recs[h]
	switch {
	case rec == nil:
		return refreshRecord{}, errRefreshInvalid
	case rec.Used || rec.ClientID != clientID:
		// a copy is in use, or another client holds this client's token: neither may go on
		n := s.revokeFamilyLocked(rec.Family)
		s.saveLocked()
		s.logf("idms: refresh token reused: sign-in revoked user=%s tokens=%d", mask(rec.Username), n)
		return refreshRecord{}, errRefreshReused
	case !now.Before(rec.Expires):
		delete(s.recs, h)
		s.saveLocked()
		return refreshRecord{}, errRefreshInvalid
	}
	rec.Used = true // kept until the family ends, to catch a copy presented later
	s.saveLocked()
	return *rec, nil
}

// revokeFamily ends one sign-in (a deleted user's, say).
func (s *refreshStore) revokeFamily(family string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revokeFamilyLocked(family) > 0 {
		s.saveLocked()
	}
}

// revokeUser ends every sign-in of a user (password changed) and says how many tokens went.
func (s *refreshStore) revokeUser(username string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for h, r := range s.recs {
		if r.Username == username {
			delete(s.recs, h)
			n++
		}
	}
	if n > 0 {
		s.saveLocked()
	}
	return n
}

func (s *refreshStore) revokeFamilyLocked(family string) int {
	n := 0
	for h, r := range s.recs {
		if r.Family == family {
			delete(s.recs, h)
			n++
		}
	}
	return n
}

// pruneLocked drops expired tokens, and used ones whose family has ended (nothing left to protect).
func (s *refreshStore) pruneLocked(now time.Time) {
	for h, r := range s.recs {
		if !now.Before(r.FamilyExpires) || (!r.Used && !now.Before(r.Expires)) {
			delete(s.recs, h)
		}
	}
}

// saveLocked writes the table when it has a file. A failed write is logged: the tokens still work until a restart.
func (s *refreshStore) saveLocked() {
	if s.file == "" {
		return
	}
	b, err := json.Marshal(s.recs)
	if err == nil {
		err = writePrivateFile(s.file, b)
	}
	if err != nil {
		s.logf("idms: refresh token file not written (tokens work until a restart): %v", err)
	}
}

func (s *refreshStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recs)
}
