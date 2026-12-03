// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
)

// Group is one MC group: who may join its calls (TS 24.481 keeps this in the group document; until a group management
// server feeds TossiCore MCX, the configuration file does).
type Group struct {
	ID      string   // the group's identity: sip:fire-team@ims.mnc001.mcc001.3gppnetwork.org
	Name    string   // what its members call it: "Fire team"
	Members []string // the members' MC identities (until an identity management server is used: their IMPUs)
}

// Groups is every group TossiCore MCX serves. Replace swaps in a new list whole (the groups file changed, mcx-groups):
// readers see the old list or the new one, never a mix, and need no lock (the index itself never changes).
type Groups struct {
	cur atomic.Pointer[groupIndex]
}

type groupIndex struct {
	byID  map[string]entry
	order []string // the groups' identities in the order given
}

type entry struct {
	group   Group
	members map[string]bool // canonical member identity -> true: membership in one look-up
}

// NewGroups checks the groups and indexes them. Every identity is made canonical (Identity), so a lookup matches
// however the SIP request spells it. It reports every problem at once: a bad identity, a group without members, the
// same group or member twice.
func NewGroups(groups []Group) (*Groups, error) {
	idx, err := buildIndex(groups)
	if err != nil {
		return nil, err
	}
	g := &Groups{}
	g.cur.Store(idx)
	return g, nil
}

// Replace puts a new list in place of the old one, checked as NewGroups checks it. A list with a problem is refused
// and the groups stay as they were.
func (g *Groups) Replace(groups []Group) error {
	idx, err := buildIndex(groups)
	if err != nil {
		return err
	}
	g.cur.Store(idx)
	return nil
}

// All is every group (members included), in the order they were given.
func (g *Groups) All() []Group {
	idx := g.cur.Load()
	out := make([]Group, 0, len(idx.order))
	for _, id := range idx.order {
		e := idx.byID[id]
		gr := e.group
		gr.Members = append([]string(nil), e.group.Members...)
		out = append(out, gr)
	}
	return out
}

// Of is the groups user is a member of.
func (g *Groups) Of(user string) []Group {
	uid, err := ParseIdentity(user)
	if err != nil {
		return nil
	}
	idx := g.cur.Load() // one version of the list throughout
	var out []Group
	for _, id := range idx.order {
		if e := idx.byID[id]; e.members[uid] {
			gr := e.group
			gr.Members = append([]string(nil), e.group.Members...)
			out = append(out, gr)
		}
	}
	return out
}

func buildIndex(groups []Group) (*groupIndex, error) {
	g := &groupIndex{byID: make(map[string]entry, len(groups))}
	var errs []error
	for i, gr := range groups {
		where := fmt.Sprintf("group %d (%s)", i, gr.ID)
		id, err := ParseIdentity(gr.ID)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: id: %w", where, err))
			continue
		}
		if _, dup := g.byID[id]; dup {
			errs = append(errs, fmt.Errorf("%s: listed twice", where))
			continue
		}
		if len(gr.Members) == 0 {
			errs = append(errs, fmt.Errorf("%s: no members", where))
		}
		e := entry{group: Group{ID: id, Name: gr.Name}, members: make(map[string]bool, len(gr.Members))}
		for _, m := range gr.Members {
			mid, err := ParseIdentity(m)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("%s: member %q: %w", where, m, err))
			case e.members[mid]:
				errs = append(errs, fmt.Errorf("%s: member %s listed twice", where, mid))
			default:
				e.members[mid] = true
				e.group.Members = append(e.group.Members, mid)
			}
		}
		g.byID[id] = e
		g.order = append(g.order, id)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return g, nil
}

// Lookup returns the group with this identity (in any spelling).
func (g *Groups) Lookup(id string) (Group, bool) {
	cid, err := ParseIdentity(id)
	if err != nil {
		return Group{}, false
	}
	e, ok := g.cur.Load().byID[cid]
	if !ok {
		return Group{}, false
	}
	gr := e.group
	gr.Members = append([]string(nil), e.group.Members...) // a copy: the caller cannot change the shared list
	return gr, true
}

// IsMember says whether user belongs to the group.
func (g *Groups) IsMember(groupID, user string) bool {
	gid, err1 := ParseIdentity(groupID)
	uid, err2 := ParseIdentity(user)
	if err1 != nil || err2 != nil {
		return false
	}
	return g.cur.Load().byID[gid].members[uid] // a missing group gives an empty entry, whose nil map answers false
}

// Count says how many groups there are.
func (g *Groups) Count() int { return len(g.cur.Load().byID) }

// Identity is the canonical form of a SIP identity: scheme and host in lower case, the user part as it is (RFC 3261
// §19.1.4: hosts compare without case, user parts with it), no port, no parameters —
// sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org.
func Identity(scheme, user, host string) string {
	scheme = strings.ToLower(scheme)
	if scheme == "" {
		scheme = "sip"
	}
	return scheme + ":" + user + "@" + strings.ToLower(host)
}

// ParseIdentity reads a sip: or sips: URI written as text ("sip:Alice@MCX.example:5060;transport=udp", with or
// without <>) and returns its canonical Identity.
func ParseIdentity(s string) (string, error) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "<"), ">")
	scheme, rest, ok := strings.Cut(s, ":")
	if l := strings.ToLower(scheme); !ok || (l != "sip" && l != "sips") {
		return "", fmt.Errorf("%q is not a sip: or sips: URI", s)
	}
	user, host, ok := strings.Cut(rest, "@")
	host, _, _ = strings.Cut(host, ";") // URI parameters
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h // a port
	}
	if !ok || user == "" || host == "" || strings.ContainsAny(user+host, " <>") {
		return "", fmt.Errorf("%q is not user@host", s)
	}
	return Identity(scheme, user, host), nil
}
