// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package directory holds what TossiCore MCX knows about its users. This file: who is signed in now, from the IMS's
// third-party REGISTERs (TS 24.229 §5.4.1.7, TS 24.379 §7.2.1) and from TossiCore MCX's own client SIP access. Groups,
// affiliations and functional aliases come later.
package directory

import (
	"context"
	"sync"
	"time"
)

// Source is where a sign-in came from. One user may be signed in from several at once (the phone's IMS client and the
// TossiCore MCX app): each source signs in and out on its own, and the user stays signed in while any of them does.
type Source uint8

const (
	// FromIMS is the S-CSCF's third-party REGISTER (internal/edge/sipedge).
	FromIMS Source = iota
	// FromClient is TossiCore MCX's own client SIP access (internal/edge/clientedge).
	FromClient

	numSources
)

// Registration is one user's sign-in.
type Registration struct {
	Identity   string    // the user's public identity: sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org
	SignedInAt time.Time // when this sign-in began; a renewal, or a sign-in from another source meanwhile, keeps it
	ExpiresAt  time.Time // when it ends unless renewed: the latest end of its sources
}

// signIns is one user's sign-in from each source; a zero or past time is no sign-in from that source.
type signIns struct {
	signedInAt time.Time
	until      [numSources]time.Time
}

// expires is when the user's last current sign-in ends; ok is false when none is current.
func (e signIns) expires(now time.Time) (end time.Time, ok bool) {
	for _, u := range e.until {
		if u.After(now) && u.After(end) {
			end, ok = u, true
		}
	}
	return end, ok
}

// Store keeps who is signed in. It is safe for many goroutines at once (sipgo handles every request in its own):
// lookups share the read lock, sign-ins and sign-outs take the write lock alone.
type Store struct {
	mu    sync.RWMutex       // many readers together, or one writer alone
	users map[string]signIns // user identity -> their sign-ins
	now   func() time.Time   // the clock; a test sets its own
}

// NewStore makes a ready-to-use Store: the map made (a nil map panics on the first write), the clock set.
func NewStore() *Store {
	return &Store{
		users: map[string]signIns{},
		now:   time.Now,
	}
}

// Register records that identity is signed in from the IMS for lifetime (RegisterFrom FromIMS).
func (s *Store) Register(identity string, lifetime time.Duration) bool {
	return s.RegisterFrom(FromIMS, identity, lifetime)
}

// RegisterFrom records that identity is signed in from src for lifetime. A sign-in while the user is signed in (from
// any source) keeps the first sign-in time; one after every sign-in ended starts afresh. It reports whether it was a
// renewal of src's own current sign-in.
func (s *Store) RegisterFrom(src Source, identity string, lifetime time.Duration) bool {
	if src >= numSources {
		return false
	}
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, here := s.users[identity]
	if _, live := e.expires(now); !here || !live { // not signed in, or every old sign-in already ended: a new one
		e = signIns{signedInAt: now}
	}
	renewal := e.until[src].After(now)
	e.until[src] = now.Add(lifetime)
	s.users[identity] = e
	return renewal
}

// Deregister removes identity's sign-in from the IMS (DeregisterFrom FromIMS).
func (s *Store) Deregister(identity string) bool {
	return s.DeregisterFrom(FromIMS, identity)
}

// DeregisterFrom removes identity's sign-in from src (the user signed out there: a REGISTER with Expires 0); a
// sign-in from another source stays. It reports whether src's sign-in was current.
func (s *Store) DeregisterFrom(src Source, identity string) bool {
	if src >= numSources {
		return false
	}
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	e, here := s.users[identity]
	if !here {
		return false
	}
	was := e.until[src].After(now)
	e.until[src] = time.Time{}
	if _, live := e.expires(now); live {
		s.users[identity] = e
	} else {
		delete(s.users, identity)
	}
	return was
}

// Lookup returns identity's sign-in, and whether it is current: one past its end counts as signed out even before the
// sweeper removes it.
func (s *Store) Lookup(identity string) (Registration, bool) {
	now := s.now()

	s.mu.RLock()
	defer s.mu.RUnlock()

	e, here := s.users[identity]
	if !here {
		return Registration{}, false
	}
	end, live := e.expires(now)
	if !live {
		return Registration{}, false
	}
	return Registration{Identity: identity, SignedInAt: e.signedInAt, ExpiresAt: end}, true
}

// SignedInFrom says whether identity is signed in from src now.
func (s *Store) SignedInFrom(src Source, identity string) bool {
	if src >= numSources {
		return false
	}
	now := s.now()

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.users[identity].until[src].After(now)
}

// IsSignedIn says whether identity is signed in now.
func (s *Store) IsSignedIn(identity string) bool {
	_, ok := s.Lookup(identity)
	return ok
}

// Count says how many users are signed in now (sign-ins that ended but are not swept yet do not count). It reads every
// entry: cheap for the once-a-minute status line.
func (s *Store) Count() int {
	now := s.now()

	s.mu.RLock()
	defer s.mu.RUnlock()

	n := 0
	for _, e := range s.users {
		if _, live := e.expires(now); live {
			n++
		}
	}
	return n
}

// Sweep removes the sign-ins that have ended, so memory does not grow with users who left without signing out (a phone
// switched off never sends Expires 0). It returns how many it removed.
func (s *Store) Sweep() int {
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	n := 0
	for id, e := range s.users {
		if _, live := e.expires(now); !live {
			delete(s.users, id) // deleting the entry being visited is safe in a Go range loop
			n++
		}
	}
	return n
}

// RunSweeper sweeps every interval until ctx ends. onSwept, if not nil, is told how many ended sign-ins a sweep removed
// (only when it removed some).
func (s *Store) RunSweeper(ctx context.Context, every time.Duration, onSwept func(n int)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n := s.Sweep(); n > 0 && onSwept != nil {
				onSwept(n)
			}
		}
	}
}
