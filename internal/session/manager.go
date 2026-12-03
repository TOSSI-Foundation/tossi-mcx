// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package session runs TossiCore MCX's group calls: who joins which call (from the SIP side), and each call's loop
// that ties the floor (internal/arbiter) to the members' legs (internal/relay). M1: chat group calls (TS 24.379
// §10.1.2) — each member INVITEs the MCPTT service with the group in its MCPTT info, and BYE leaves.
package session

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
)

// Config is how calls are run.
type Config struct {
	Address netip.Addr     // put in SDP answers: where members send their media and floor control
	Floor   arbiter.Config // every call's floor timers and policy
	// VideoTransmit is the longest one video transmission may last (the video call's T2): a camera streams for
	// minutes, a voice turn is capped at Floor.StopTalking (30 s). 0 = DefaultVideoTransmit.
	VideoTransmit time.Duration
	// OnRemoved is told each dialog that the session layer ended on its own (a call that ended after its hang
	// time, a broadcast that is over, a private call whose other party left), so the edge can send that member a
	// BYE. It runs on its own goroutine, never with the Manager's lock held. nil: nobody is told.
	OnRemoved func(dialog, why string)
	// Listens, when set, says whether a user listens to a group (their affiliation): a group call invites only those
	// who do; known false (the user never said) invites them all the same. nil: everyone is invited.
	Listens func(user, group string) (listens, known bool)
	// OnMedia, when set, is told each member's media coming up (joined: where the UE and the server send voice and
	// floor control) and going down (left), for mission critical QoS (internal/n5). It is called with the Manager's
	// lock held, so it must not block (the AF only queues the event).
	OnMedia func(MediaEvent)
}

// MediaEvent is a member's media up or down: what the AF asks the PCF to give priority to.
type MediaEvent struct {
	Dialog, User           string
	Up                     bool
	UE                     netip.Addr // where the member's media comes from (the flow's address on the client edge)
	UERtp, UEFloor         int
	ServerRtp, ServerFloor int
	Video                  bool // the media is video (MCVideo): its QoS is the video one
}

// DefaultVideoTransmit is the longest video transmission when Config.VideoTransmit is not set (live 2026-11-12: the
// 30 s voice limit cut every camera stream after ~450 frames).
const DefaultVideoTransmit = 10 * time.Minute

// floorFor is the floor configuration of a new call: a video call's turns may last VideoTransmit.
func (m *Manager) floorFor(video bool) arbiter.Config {
	cfg := m.cfg.Floor
	if video {
		cfg.StopTalking = m.cfg.VideoTransmit
		if cfg.StopTalking <= 0 {
			cfg.StopTalking = DefaultVideoTransmit
		}
	}
	return cfg
}

// callKey is a group call's key: an MCVideo call of a group is another call than its MCPTT call.
func callKey(group string, video bool) string {
	if video {
		return "video:" + group
	}
	return group
}

// Refusal is a join that cannot be served, with the SIP answer to give.
type Refusal struct {
	Code   int
	Reason string
}

func (r *Refusal) Error() string { return fmt.Sprintf("%d %s", r.Code, r.Reason) }

func refuse(code int, reason string) error { return &Refusal{code, reason} }

// JoinRequest is an INVITE to the MCPTT service, read.
type JoinRequest struct {
	Dialog string // the SIP dialog it came in (its Call-ID)
	User   string // the caller, as the IMS asserts them (P-Asserted-Identity)
	Info   Info
	Offer  Offer
	// Invited is set when the server invited this user and they answered with their offer: the call's key
	// (Initiated.Call).
	Invited string
	// RequireSRTP refuses an offer without keys for its voice and floor control (the app edge: SRTP is not optional
	// there).
	RequireSRTP bool
	// RunningOnly is a chat join that only joins the group's call running now (a client switching to a call it was
	// told about): with none running it is refused (404) and no call starts, so nobody is left alone in an empty call.
	RunningOnly bool
}

// Manager keeps every call and every member's dialog. Join and Leave come from the SIP server's goroutines, many at
// once: the maps are behind mu. A call's own state is not: only its loop touches it, and the Manager only sends the
// loop events — never waiting for it while holding mu for long, and the loop never takes mu, so they cannot deadlock.
type Manager struct {
	cfg    Config
	groups *directory.Groups
	users  *directory.Store
	pool   *relay.Pool
	now    func() time.Time

	mu      sync.Mutex
	calls   map[string]*call           // call key (group identity, or "private:<dialog>") -> its call
	dialogs map[string]*member         // dialog -> the member who joined in it
	invited map[string]map[string]bool // call key -> the users invited to it who have not joined yet
	// call key -> the users who hung up on that call themselves (or declined it): late entry never rings them into it
	// again; their own join or PTT on the group, or the group's next call, does
	left map[string]map[string]bool
}

// NewManager makes a Manager with no calls.
func NewManager(cfg Config, groups *directory.Groups, users *directory.Store, pool *relay.Pool) *Manager {
	return &Manager{
		cfg: cfg, groups: groups, users: users, pool: pool, now: time.Now,
		calls:   map[string]*call{},
		dialogs: map[string]*member{},
		invited: map[string]map[string]bool{},
		left:    map[string]map[string]bool{},
	}
}

// Join adds the caller to their group's chat call (starting it if they are the first), or, with r.Invited set, puts
// an invited member into the call they were invited to (they answered the server's INVITE with their offer). It
// returns the SDP answer; a refused join returns a *Refusal. Calls that invite people start with Initiate.
func (m *Manager) Join(r JoinRequest) ([]byte, error) {
	user, err := m.caller(r)
	if err != nil {
		return nil, err
	}
	if r.Invited != "" {
		return m.joinInvited(user, r)
	}
	switch r.Info.SessionType {
	case "chat":
	case "prearranged", "private":
		return nil, refuse(501, "Prearranged group calls not served yet")
	default:
		return nil, refuse(488, fmt.Sprintf("Session type %q not served", r.Info.SessionType))
	}
	group, ok := m.groups.Lookup(r.Info.RequestURI)
	if !ok {
		return nil, refuse(404, "No such group")
	}
	if !m.groups.IsMember(group.ID, user) {
		return nil, refuse(403, "Not a member of the group")
	}
	if r.Offer.FloorPort == 0 {
		return nil, refuse(488, "No floor control stream offered")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	key := callKey(group.ID, r.Info.Video)
	if answer, again, err := m.rejoinLocked(r, user, key); again {
		return answer, err
	}
	c := m.calls[key] // a pre-arranged or broadcast call of the group takes late joiners too
	if r.RunningOnly && c == nil {
		return nil, refuse(404, "No group call running")
	}
	delete(m.left[key], user) // their own join: from now on late entry may ring them into this call again
	return m.admitLocked(c, callSpec{key: key, kind: Chat, video: r.Info.Video}, r, user,
		admitOpts{receiveOnly: c != nil && c.kind == Broadcast})
}

// Initiated is a call that Initiate started (or joined): the initiator's answer, and whom the edge must invite.
type Initiated struct {
	Answer []byte
	Call   string   // the call's key: an invited member's JoinRequest.Invited names it
	Invite []string // the MCPTT IDs to invite now: signed in, not in the call yet
	Info   Info     // the call, as the invitations describe it (session type, group or callee, caller, urgency)
}

// Initiate starts a pre-arranged, broadcast, emergency or imminent peril group call, or a private call, for the
// caller, who joins it at once with the floor asked for (automatic commencement, implicit floor request). When the
// group's call runs already, the caller joins it, and an emergency raises it to an emergency call. The edge then
// invites Initiated.Invite; each one who answers comes back through Join with Invited set.
func (m *Manager) Initiate(r JoinRequest) (Initiated, error) {
	user, err := m.caller(r)
	if err != nil {
		return Initiated{}, err
	}
	urgency := urgencyOf(r.Info)
	var kind Kind
	switch r.Info.SessionType {
	case "prearranged":
		kind = Prearranged
		if r.Info.Broadcast {
			kind = Broadcast
		}
	case "private":
		kind = Private
	default:
		return Initiated{}, refuse(488, fmt.Sprintf("Session type %q does not invite anyone", r.Info.SessionType))
	}
	if r.Offer.FloorPort == 0 {
		return Initiated{}, refuse(488, "No floor control stream offered")
	}
	spec := callSpec{kind: kind, initiator: user, urgency: urgency, video: r.Info.Video}
	info := Info{SessionType: r.Info.SessionType, CallingUser: user, Emergency: urgency == Emergency,
		ImminentPeril: urgency == ImminentPeril, Broadcast: kind == Broadcast, Video: r.Info.Video}
	groupID := "" // the group whose affiliations decide who is invited
	var candidates []string
	if kind == Private {
		callee, err := directory.ParseIdentity(r.Info.RequestURI)
		switch {
		case err != nil:
			return Initiated{}, refuse(404, "No such user")
		case callee == user:
			return Initiated{}, refuse(488, "A private call to yourself")
		case !m.users.IsSignedIn(callee):
			return Initiated{}, refuse(480, "The user is not reachable")
		}
		spec.key = "private:" + r.Dialog
		info.RequestURI = callee
		candidates = []string{callee}
	} else {
		group, ok := m.groups.Lookup(r.Info.RequestURI)
		if !ok {
			return Initiated{}, refuse(404, "No such group")
		}
		if !m.groups.IsMember(group.ID, user) {
			return Initiated{}, refuse(403, "Not a member of the group")
		}
		spec.key = callKey(group.ID, spec.video)
		info.RequestURI = group.ID
		candidates = group.Members
		groupID = group.ID
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if answer, again, err := m.rejoinLocked(r, user, spec.key); again {
		return Initiated{Answer: answer, Call: spec.key, Info: info}, err
	}
	c := m.calls[spec.key]
	delete(m.left[spec.key], user) // their own call (or PTT on the group): late entry may ring them into it again
	if c != nil {
		// the group's call runs: the initiator joins it; urgency only ever rises (an emergency call stays one)
		spec.kind = c.kind
		info.Broadcast = c.kind == Broadcast
		if urgency > c.urg {
			c.urg = urgency
			c.send(urgent{urgency, user})
		}
	}
	answer, err := m.admitLocked(c, spec, r, user, admitOpts{implicit: true, priority: urgency.priority(),
		receiveOnly: c != nil && c.kind == Broadcast && c.initiator != user})
	if err != nil {
		return Initiated{}, err
	}
	c = m.calls[spec.key]
	in := map[string]bool{}
	for _, mem := range m.dialogs {
		if mem.call == c {
			in[mem.user] = true
		}
	}
	var invite []string
	for _, u := range candidates {
		if u == user || in[u] || !m.users.IsSignedIn(u) {
			continue
		}
		if kind != Private && m.cfg.Listens != nil {
			if listens, known := m.cfg.Listens(u, groupID); known && !listens {
				continue // they do not listen to this group (not affiliated)
			}
		}
		invite = append(invite, u)
	}
	if m.invited[spec.key] == nil {
		m.invited[spec.key] = map[string]bool{}
	}
	for _, u := range invite {
		m.invited[spec.key][u] = true
	}
	return Initiated{Answer: answer, Call: spec.key, Invite: invite, Info: info}, nil
}

// joinInvited puts an invited member into their call; only someone the call invited may (a private call is no
// party line).
func (m *Manager) joinInvited(user string, r JoinRequest) ([]byte, error) {
	if r.Offer.FloorPort == 0 {
		return nil, refuse(488, "No floor control stream offered")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.calls[r.Invited]
	if c == nil {
		return nil, refuse(404, "The call has ended")
	}
	if answer, again, err := m.rejoinLocked(r, user, r.Invited); again {
		return answer, err
	}
	if !m.invited[r.Invited][user] {
		return nil, refuse(403, "Not invited to this call")
	}
	delete(m.invited[r.Invited], user)
	return m.admitLocked(c, callSpec{key: r.Invited, kind: c.kind, video: c.video}, r, user, admitOpts{receiveOnly: c.kind == Broadcast})
}

// caller is the joining user, signed in.
func (m *Manager) caller(r JoinRequest) (string, error) {
	user, err := directory.ParseIdentity(r.User)
	if err != nil {
		return "", refuse(403, "No identity asserted")
	}
	if !m.users.IsSignedIn(user) {
		return "", refuse(403, "Not signed in to TossiCore MCX")
	}
	return user, nil
}

// rejoinLocked handles a known dialog (a re-INVITE): the same session again, only for the user who made it and in
// the same call. Another user with the same dialog (a Call-ID collision, or a guess) never gets that member's media
// ports, nor replaces them. again reports that the dialog was known.
func (m *Manager) rejoinLocked(r JoinRequest, user, key string) (answer []byte, again bool, err error) {
	old := m.dialogs[r.Dialog]
	if old == nil {
		return nil, false, nil
	}
	if old.user != user {
		logger.PttLog.Warnw("Join refused: dialog held by another user", "call", key, "user", logger.MaskIdentity(user))
		return nil, true, refuse(403, "Dialog in use")
	}
	if old.call.group != key {
		return nil, true, refuse(488, "A call cannot move to another group")
	}
	return old.answer, true, nil
}

// admitOpts is how a member is admitted.
type admitOpts struct {
	implicit    bool  // the join asks for the floor (an initiator)
	receiveOnly bool  // listens only
	priority    uint8 // their floor priority when their requests name none; 0 = the call's default
}

// admitLocked opens the member's media leg and puts them into call c, or into a new call made from spec when c is
// nil. The same user's older dialog in the call (a phone that restarted) is replaced. m.mu must be held.
func (m *Manager) admitLocked(c *call, spec callSpec, r JoinRequest, user string, o admitOpts) ([]byte, error) {
	if spec.video != r.Offer.Video || (c != nil && c.video != r.Offer.Video) {
		return nil, refuse(488, "The offer's media is not the call's: video for MCVideo, audio for MCPTT")
	}
	if len(r.Offer.Formats) == 0 {
		return nil, refuse(488, "No media format offered")
	}
	if (r.Offer.MediaCrypto == nil) != (r.Offer.FloorCrypto == nil) {
		return nil, refuse(488, "SRTP for the voice and the floor control together, or neither")
	}
	if r.RequireSRTP && r.Offer.MediaCrypto == nil {
		return nil, refuse(488, "SRTP required: no keys for the voice and the floor control")
	}
	format := r.Offer.Formats[0] // the first member's first choice becomes the call's codec
	if r.Offer.Video {           // an MCVideo call's codec is H.264 (TS 26.281): the first H.264 format offered
		found := false
		for _, f := range r.Offer.Formats {
			if strings.HasPrefix(strings.ToUpper(f.Name), "H264/") {
				format, found = f, true
				break
			}
		}
		if !found {
			return nil, refuse(488, "H.264 not offered")
		}
	}
	if c != nil {
		var ok bool
		if format, ok = pick(r.Offer.Formats, c.format); !ok {
			return nil, refuse(488, "The call's codec "+c.format.Name+" not offered")
		}
	}
	leg, err := m.pool.Open()
	if err != nil {
		logger.PttLog.Warnw("Join refused: no media ports", "call", spec.key, "error", err)
		return nil, refuse(503, "No media ports free")
	}
	leg.Expect(r.Offer.IP, r.Offer.MediaPort, r.Offer.FloorPort)

	if c == nil {
		c = newCall(spec, format, m.floorFor(spec.video), rand.Uint32(), m.now, func(c *call, why string) { go m.endCall(c, why) })
		c.urg = spec.urgency
		m.calls[spec.key] = c
		go c.run()
		label := spec.key
		if spec.kind == Private {
			label = "private"
		}
		logger.PttLog.Infow("Call started", "call", label, "kind", spec.kind, "urgency", spec.urgency,
			"by", logger.MaskIdentity(spec.initiator), "codec", format.Name)
	}
	for d, other := range m.dialogs { // the same user from a new dialog (a phone that restarted): the old one goes
		if other.user == user && other.call == c {
			delete(m.dialogs, d)
			m.mediaDown(d)
			c.send(left{other})
		}
	}

	accepted := FloorParams{Queueing: r.Offer.Floor.Queueing && m.cfg.Floor.QueueLimit > 0, ImplicitRequest: r.Offer.Floor.ImplicitRequest}
	mem := &member{user: user, dialog: r.Dialog, leg: leg, pt: format.PT, floor: accepted, call: c,
		implicit: o.implicit, receiveOnly: o.receiveOnly, priority: o.priority}
	ans := Answer{
		IP: m.cfg.Address, SessionID: uint64(m.now().Unix()),
		MediaPort: leg.Port(relay.Media), Format: format,
		FloorPort: leg.Port(relay.Floor), Floor: accepted,
	}
	if r.Offer.MediaCrypto != nil { // SRTP: this member's own keys from the server, for each stream
		var err error
		if ans.MediaCrypto, err = newCrypto(r.Offer.MediaCrypto.Tag); err == nil {
			ans.FloorCrypto, err = newCrypto(r.Offer.FloorCrypto.Tag)
		}
		if err == nil {
			mem.media, err = newPair(r.Offer.MediaCrypto, ans.MediaCrypto)
		}
		if err == nil {
			mem.floorKeys, err = newPair(r.Offer.FloorCrypto, ans.FloorCrypto)
		}
		if err != nil {
			leg.Close()
			return nil, refuse(500, "SRTP keys not made")
		}
	}
	mem.answer = ans.Marshal(r.Offer)
	m.dialogs[r.Dialog] = mem
	if m.cfg.OnMedia != nil {
		m.cfg.OnMedia(MediaEvent{Dialog: r.Dialog, User: user, Up: true, UE: r.Offer.IP, UERtp: r.Offer.MediaPort,
			UEFloor: r.Offer.FloorPort, ServerRtp: leg.Port(relay.Media), ServerFloor: leg.Port(relay.Floor),
			Video: r.Offer.Video})
	}
	c.send(joined{mem})
	go leg.Run(func(p relay.Packet) { c.send(received{mem, p}) })
	return mem.answer, nil
}

// endCall ends c on its own decision (hang time, broadcast over, the other party gone): every member's dialog goes,
// and the edge is told about each (OnRemoved), so it can send them a BYE.
func (m *Manager) endCall(c *call, why string) {
	m.mu.Lock()
	if m.calls[c.group] != c {
		m.mu.Unlock()
		return // ended already
	}
	delete(m.calls, c.group)
	delete(m.invited, c.group)
	delete(m.left, c.group)
	var gone []string
	for d, mem := range m.dialogs {
		if mem.call == c {
			delete(m.dialogs, d)
			m.mediaDown(d)
			gone = append(gone, d)
		}
	}
	notify := m.cfg.OnRemoved
	m.mu.Unlock()
	c.send(stop{why})
	if notify != nil {
		for _, d := range gone {
			notify(d, why)
		}
	}
}

// mediaDown tells OnMedia a dialog's media is gone. m.mu must be held.
func (m *Manager) mediaDown(dialog string) {
	if m.cfg.OnMedia != nil {
		m.cfg.OnMedia(MediaEvent{Dialog: dialog})
	}
}

// SetOnRemoved sets Config.OnRemoved after the Manager is made (the edge that sends the BYEs needs the Manager first).
func (m *Manager) SetOnRemoved(fn func(dialog, why string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.OnRemoved = fn
}

// pick is the offer's format that is the call's, with the PT this offer gives it.
func pick(offered []Format, call Format) (Format, bool) {
	for _, f := range offered {
		if f.Same(call.Name) {
			return f, true
		}
	}
	return Format{}, false
}

// Leave takes the member of dialog out of their call (a BYE); the last one out ends the call. It reports whether the
// dialog was known.
func (m *Manager) Leave(dialog string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leaveLocked(dialog)
}

// HungUp is Leave for a member who hung up themselves: late entry does not ring them into this call again (the
// group's next call, or their own join or PTT on the group, does). A member who left for another reason (a more
// urgent call took over, the app went offline) is rung in again once free.
func (m *Manager) HungUp(dialog string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mem := m.dialogs[dialog]; mem != nil {
		m.markLeftLocked(mem.call.group, mem.user)
	}
	return m.leaveLocked(dialog)
}

// leaveLocked is Leave with m.mu held.
func (m *Manager) leaveLocked(dialog string) bool {
	mem := m.dialogs[dialog]
	if mem == nil {
		return false
	}
	delete(m.dialogs, dialog)
	m.mediaDown(dialog)
	c := mem.call
	c.send(left{mem})
	if m.membersOf(c) == 0 {
		delete(m.calls, c.group)
		delete(m.invited, c.group)
		delete(m.left, c.group)
		c.send(stop{"the last member left"}) // the loop logs the end, after the leaves before it
	}
	return true
}

func (m *Manager) markLeftLocked(call, user string) {
	if m.calls[call] == nil {
		return
	}
	if m.left[call] == nil {
		m.left[call] = map[string]bool{}
	}
	m.left[call][user] = true
}

// NotTaken is an invitation of user to call that was not taken: they are no longer invited (late entry may offer the
// call again once they are free, a 486 Busy Here being "not now"); declined (603 Decline) is "not this call", as
// hanging up on it.
func (m *Manager) NotTaken(call, user string, declined bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if inv := m.invited[call]; inv != nil {
		delete(inv, user)
	}
	if declined {
		m.markLeftLocked(call, user)
	}
}

// EndEmergency makes the group's running voice call a normal call again (its emergency was ended: no alert is in
// force in the group any more). Nothing happens when the call is not an emergency, or none runs.
func (m *Manager) EndEmergency(group string) {
	gid, err := directory.ParseIdentity(group)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.calls[callKey(gid, false)]
	if c == nil || c.urg == Normal {
		return
	}
	c.urg = Normal
	c.send(calm{})
}

// LateEntry is the group calls running now that user should be rung into (late entry): the pre-arranged and
// broadcast voice calls of groups they are a member of and listen to, which they are not in, are not being invited
// to, and did not hang up on. only, when not empty, limits it to those groups (the ones they just started listening
// to). The most urgent come first; each is an invitation of user alone, who is marked invited. The edge sends them
// one after the other: a client in a call takes a more urgent one or answers 486 Busy Here, which it remembers.
func (m *Manager) LateEntry(user string, only []string) []Initiated {
	uid, err := directory.ParseIdentity(user)
	if err != nil || !m.users.IsSignedIn(uid) {
		return nil
	}
	want := map[string]bool{}
	for _, g := range only {
		if gid, err := directory.ParseIdentity(g); err == nil {
			want[gid] = true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	in := map[*call]bool{}
	for _, mem := range m.dialogs {
		if mem.user == uid {
			in[mem.call] = true
		}
	}
	type offer struct {
		urg Urgency
		in  Initiated
	}
	var offers []offer
	for key, c := range m.calls {
		if c.video || (c.kind != Prearranged && c.kind != Broadcast) || in[c] || m.left[key][uid] || m.invited[key][uid] {
			continue
		}
		if len(want) > 0 && !want[key] {
			continue
		}
		if !m.groups.IsMember(key, uid) {
			continue
		}
		if m.cfg.Listens != nil {
			if listens, known := m.cfg.Listens(uid, key); known && !listens {
				continue
			}
		}
		if m.invited[key] == nil {
			m.invited[key] = map[string]bool{}
		}
		m.invited[key][uid] = true
		offers = append(offers, offer{c.urg, Initiated{Call: key, Invite: []string{uid}, Info: Info{
			SessionType: "prearranged", RequestURI: key, CallingUser: c.initiator, Emergency: c.urg == Emergency,
			ImminentPeril: c.urg == ImminentPeril, Broadcast: c.kind == Broadcast}}})
	}
	sort.Slice(offers, func(i, j int) bool {
		if offers[i].urg != offers[j].urg {
			return offers[i].urg > offers[j].urg
		}
		return offers[i].in.Call < offers[j].in.Call
	})
	out := make([]Initiated, len(offers))
	for i, o := range offers {
		out[i] = o.in
	}
	return out
}

func (m *Manager) membersOf(c *call) int {
	n := 0
	for _, mem := range m.dialogs {
		if mem.call == c {
			n++
		}
	}
	return n
}

// Stats says how many calls run and how many members they have, for the status line.
func (m *Manager) Stats() (calls, members int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls), len(m.dialogs)
}

// Close ends every call and waits for their loops to stop.
func (m *Manager) Close() {
	m.mu.Lock()
	calls := m.calls
	for d := range m.dialogs {
		m.mediaDown(d)
	}
	m.calls, m.dialogs = map[string]*call{}, map[string]*member{}
	m.mu.Unlock()
	for _, c := range calls {
		c.send(stop{"the server stops"})
		<-c.done
	}
}

// IsRefusal returns the Refusal inside err, if it is one.
func IsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	ok := errors.As(err, &r)
	return r, ok
}
