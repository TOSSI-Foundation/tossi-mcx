// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/sha256"
	"sync"
	"time"
)

// grant is what a pending authorization code stands for.
type grant struct {
	clientID, redirectURI, challenge string
	username, mcpttID                string
	scope, nonce                     string
	authTime, expires                time.Time
}

// codeStore keeps pending authorization codes, keyed by SHA-256 of the code (a memory dump shows no usable code).
// Bounded: expired codes are swept at most every pruneInterval, and when full; a full table refuses new codes.
type codeStore struct {
	mu        sync.Mutex
	m         map[[sha256.Size]byte]grant
	max       int
	lastPrune time.Time
}

func newCodeStore(max int) *codeStore {
	return &codeStore{m: make(map[[sha256.Size]byte]grant), max: max}
}

func (s *codeStore) put(now time.Time, code string, g grant) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastPrune) >= pruneInterval || len(s.m) >= s.max {
		s.prune(now)
	}
	if len(s.m) >= s.max {
		return false
	}
	s.m[sha256.Sum256([]byte(code))] = g
	return true
}

// take removes the code and returns its grant if it was there and is not expired. A second take of the same code
// (a replay) finds nothing.
func (s *codeStore) take(now time.Time, code string) (grant, bool) {
	k := sha256.Sum256([]byte(code))
	s.mu.Lock()
	g, ok := s.m[k]
	delete(s.m, k)
	s.mu.Unlock()
	if !ok || !now.Before(g.expires) {
		return grant{}, false
	}
	return g, true
}

func (s *codeStore) prune(now time.Time) {
	for k, g := range s.m {
		if !now.Before(g.expires) {
			delete(s.m, k)
		}
	}
	s.lastPrune = now
}

func (s *codeStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// attempts is the failure record of one username or one client IP.
type attempts struct {
	fails       int
	last        time.Time
	lockedUntil time.Time
}

// lockout counts failed logins per key (username, client IP): maxFailures within failureWindow locks the key for
// lockoutDuration. An attempt is counted when it begins (and given back on success), so parallel guesses cannot
// overrun the limit. Bounded: idle entries are swept; a full table refuses new keys (fail closed).
type lockout struct {
	mu        sync.Mutex
	m         map[string]*attempts
	max       int
	lastPrune time.Time
}

func newLockout(max int) *lockout { return &lockout{m: make(map[string]*attempts), max: max} }

// begin reserves one attempt for every key. It refuses, reserving nothing, when a key is locked or the table is full;
// wait is how long until a retry can succeed.
func (l *lockout) begin(now time.Time, keys ...string) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastPrune) >= pruneInterval {
		l.prune(now)
	}
	fresh := 0
	for _, k := range keys {
		a := l.m[k]
		if a == nil {
			fresh++
			continue
		}
		if now.Before(a.lockedUntil) {
			return false, a.lockedUntil.Sub(now)
		}
	}
	if len(l.m)+fresh > l.max {
		l.prune(now)
		if len(l.m)+fresh > l.max {
			return false, lockoutDuration
		}
	}
	for _, k := range keys {
		a := l.m[k]
		if a == nil {
			a = &attempts{}
			l.m[k] = a
		}
		if !a.lockedUntil.IsZero() || now.Sub(a.last) > failureWindow {
			*a = attempts{} // a lockout that ran out, or failures long ago: start over
		}
		a.fails++
		a.last = now
		if a.fails >= maxFailures {
			a.lockedUntil = now.Add(lockoutDuration)
		}
	}
	return true, 0
}

// succeeded ends a good login: the username starts over; the IP gets its reserved attempt back (an attacker's own
// account must not wipe the IP's other failures).
func (l *lockout) succeeded(userKey, ipKey string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, userKey)
	if a := l.m[ipKey]; a != nil {
		if a.fails > 0 {
			a.fails--
		}
		if a.fails < maxFailures {
			a.lockedUntil = time.Time{}
		}
	}
}

func (l *lockout) prune(now time.Time) {
	for k, a := range l.m {
		if now.Before(a.lockedUntil) {
			continue
		}
		if a.fails == 0 || !a.lockedUntil.IsZero() || now.Sub(a.last) > failureWindow {
			delete(l.m, k)
		}
	}
	l.lastPrune = now
}
