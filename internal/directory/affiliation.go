// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"sort"
	"sync"
	"time"
)

// Affiliations are the groups each user listens to (TS 24.379 §9.2): a client tells the server its complete list
// (a PUBLISH), which lasts until it expires or the next list replaces it. A user who never said is not known here,
// and is treated as listening to all their groups (older clients, the IMS path).
type Affiliations struct {
	mu  sync.Mutex
	m   map[string]affiliation // canonical user -> their list
	now func() time.Time
}

type affiliation struct {
	groups  map[string]bool
	expires time.Time
}

func NewAffiliations() *Affiliations {
	return &Affiliations{m: map[string]affiliation{}, now: time.Now}
}

// Set replaces user's list for ttl and returns the groups it adds to the list in force (all of them when none was):
// the ones the user just started listening to, sorted. An empty list means: listening to none of their groups. A
// refresh of the same list adds none.
func (a *Affiliations) Set(user string, groups []string, ttl time.Duration) (added []string) {
	uid, err := ParseIdentity(user)
	if err != nil {
		return nil
	}
	set := make(map[string]bool, len(groups))
	for _, g := range groups {
		if gid, err := ParseIdentity(g); err == nil {
			set[gid] = true
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old, had := a.m[uid]
	live := had && a.now().Before(old.expires)
	for g := range set {
		if !live || !old.groups[g] {
			added = append(added, g)
		}
	}
	sort.Strings(added)
	a.m[uid] = affiliation{groups: set, expires: a.now().Add(ttl)}
	return added
}

// Clear forgets user's list (they signed out): they are unknown again.
func (a *Affiliations) Clear(user string) {
	if uid, err := ParseIdentity(user); err == nil {
		a.mu.Lock()
		delete(a.m, uid)
		a.mu.Unlock()
	}
}

// Listens says whether user listens to group: known is false when the user has no list in force (then the caller
// decides: invite them).
func (a *Affiliations) Listens(user, group string) (listens, known bool) {
	uid, err1 := ParseIdentity(user)
	gid, err2 := ParseIdentity(group)
	if err1 != nil || err2 != nil {
		return false, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	af, ok := a.m[uid]
	if !ok {
		return false, false
	}
	if !a.now().Before(af.expires) {
		delete(a.m, uid)
		return false, false
	}
	return af.groups[gid], true
}
