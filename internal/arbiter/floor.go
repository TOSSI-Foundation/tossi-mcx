// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package arbiter

import (
	"math/rand/v2"
	"time"
)

// The floor control server of one call (TS 24.380 §6.3.4, the 'general floor control operation', with the parts of
// §6.3.5 that answer a single participant). It is a pure state machine: every input carries the time it happened and
// every method returns the messages to send, so it runs no goroutine and no real timer of its own. Its owner (the
// call's loop) feeds it floor messages, media indications and the passing of time (Expire at NextDeadline).
//
// Not here yet: multi-talker, dual floor (override), emergency and imminent-peril upgrades, privacy, Track Info.

// State is the floor's general state (the 'G' states).
type State int

const (
	Idle          State = iota // no one may talk
	Taken                      // one participant may talk
	PendingRevoke              // the talker was told to stop and has T3 to do so
)

func (s State) String() string {
	switch s {
	case Idle:
		return "idle"
	case Taken:
		return "taken"
	case PendingRevoke:
		return "pending revoke"
	}
	return "unknown"
}

// RevokeNoPermission is the Floor Revoke cause for a participant who sends media without the floor (§8.2.10).
const RevokeNoPermission uint16 = 3

// Config is a floor's timers (TS 24.380 §11.1.3; 0 turns a timer off) and its policy.
type Config struct {
	EndOfMedia      time.Duration // T1: this long without the talker's media ends their turn
	StopTalking     time.Duration // T2: the longest turn, counted from the talker's first media packet
	StopGrace       time.Duration // T3: after a Floor Revoke, the time the talker has to stop
	Inactivity      time.Duration // T4: an idle floor this long tells the call it may end
	IdleRepeat      time.Duration // T7: Floor Idle is sent again this often ...
	IdleRepeats     int           // C7: ... this many times in all
	RevokeRepeat    time.Duration // T8: Floor Revoke is sent again this often while it is not obeyed
	GrantedRepeat   time.Duration // T20: a Floor Granted from the queue is sent again until media comes ...
	GrantedRepeats  int           // C20: ... this many times in all
	QueueLimit      int           // the most requests that wait for the floor; 0 = no queue
	DefaultPriority uint8         // a request's priority when it names none, or may not name one
	PreemptPriority uint8         // a request at or above this, and above the talker's, takes the floor; 0 = never
	Indicator       uint16        // the call's Floor Indicator bits (broadcast, emergency ...); 0 = a normal call
}

// DefaultConfig is TS 24.380's defaults, a queue of 10 and no pre-emption.
func DefaultConfig() Config {
	return Config{
		EndOfMedia: 4 * time.Second, StopTalking: 30 * time.Second, StopGrace: 3 * time.Second,
		Inactivity: 30 * time.Second, IdleRepeat: time.Second, IdleRepeats: 10,
		RevokeRepeat: time.Second, GrantedRepeat: time.Second, GrantedRepeats: 3,
		QueueLimit: 10, DefaultPriority: 1,
	}
}

// Participant is one member of the call, as floor control sees them (what their SDP negotiated, TS 24.380 §14).
type Participant struct {
	ID          string // their MCPTT ID
	Queueing    bool   // "mc_queueing": their requests may wait in the queue
	MaxPriority *uint8 // "mc_priority": the highest priority they may ask for; nil = not negotiated
	ReceiveOnly bool   // they may listen, never talk
	// Priority is their requests' priority when a request names none: the server's own decision (an emergency
	// call's initiator, a commander), so it does not depend on what the phone asks for. 0 = the call's default.
	Priority uint8
}

// Out is one message to send to one participant.
type Out struct {
	To  string // the participant's ID
	Msg Message
}

type timer int

const (
	tEndOfMedia    timer = iota // T1
	tStopTalking                // T2
	tStopGrace                  // T3
	tInactivity                 // T4
	tIdleRepeat                 // T7
	tRevokeRepeat               // T8
	tGrantedRepeat              // T20
	numTimers
)

// request is one waiting floor request.
type request struct {
	id       string
	priority uint8
}

// Floor is the floor of one call. It is not safe for concurrent use: one goroutine owns it.
type Floor struct {
	cfg     Config
	ssrc    uint32                 // the server's SSRC in this call
	members map[string]Participant // by ID
	order   []string               // member IDs in join order: "everyone" is sent to in a fixed order

	state       State
	talker      string    // who has the floor (Taken, PendingRevoke)
	priority    uint8     // the talker's effective priority
	audioSSRC   uint32    // the SSRC the talker's media must carry, given in Floor Granted
	revokeCause uint16    // why the talker is being revoked (PendingRevoke)
	queue       []request // waiting requests: highest priority first, first come first within a priority
	seq         uint16    // Message Sequence Number of the last Floor Taken / Floor Idle
	idleSent    int       // C7
	grantedSent int       // C20

	due        [numTimers]time.Time // when each timer fires; zero = not running
	toldToStop map[string]time.Time // members sending media without the floor: when each was last revoked
	newSSRC    func() uint32
	usedSSRC   map[uint32]struct{} // every audio SSRC granted in this call: never twice (one SRTP index space each)
}

// NewFloor makes the floor of a new call: idle, no members, serverSSRC as its own SSRC.
func NewFloor(cfg Config, serverSSRC uint32, now time.Time) *Floor {
	f := &Floor{
		cfg: cfg, ssrc: serverSSRC,
		members:    map[string]Participant{},
		toldToStop: map[string]time.Time{},
		newSSRC:    rand.Uint32,
	}
	f.start(tInactivity, now, cfg.Inactivity)
	return f
}

// State returns the floor's state, Talker who has the floor ("" when idle).
func (f *Floor) State() State   { return f.state }
func (f *Floor) Talker() string { return f.talker }

// TalkerSSRC is the SSRC the talker's media carries (given in their grant); 0 when nobody has the floor.
func (f *Floor) TalkerSSRC() uint32 { return f.audioSSRC }

// Queue returns the waiting members, next first.
func (f *Floor) Queue() []string {
	ids := make([]string, len(f.queue))
	for i, r := range f.queue {
		ids[i] = r.id
	}
	return ids
}

// Join adds a member (or updates one who is in already) and tells them the floor's state.
func (f *Floor) Join(p Participant) []Out {
	if _, in := f.members[p.ID]; in {
		f.members[p.ID] = p
		return nil
	}
	f.members[p.ID] = p
	f.order = append(f.order, p.ID)
	f.seq++
	if f.state == Idle {
		return []Out{{p.ID, f.idleMsg()}}
	}
	return []Out{{p.ID, f.takenMsg()}}
}

// Leave removes a member: their place in the queue goes, and if they had the floor it moves on.
func (f *Floor) Leave(id string, now time.Time) []Out {
	if _, in := f.members[id]; !in {
		return nil
	}
	delete(f.members, id)
	delete(f.toldToStop, id)
	for i, m := range f.order {
		if m == id {
			f.order = append(f.order[:i], f.order[i+1:]...)
			break
		}
	}
	f.unqueue(id)
	if id == f.talker {
		return f.enterIdle(now)
	}
	return nil
}

// Receive handles a floor message from a member. Messages from anyone else, and messages with no procedure in the
// floor's state, are dropped (§6.3.4.1).
func (f *Floor) Receive(from string, m Message, now time.Time) []Out {
	p, in := f.members[from]
	if !in {
		return nil
	}
	var out []Out
	if m.AckRequested && m.Subtype != FloorAck {
		acked := m.Subtype
		out = append(out, Out{from, f.msg(Message{Subtype: FloorAck, Source: U16(SourceControlling), AckedType: &acked})})
	}
	switch m.Subtype {
	case FloorRequest:
		out = append(out, f.request(p, m, now)...)
	case FloorRelease:
		out = append(out, f.release(p, now)...)
	case FloorQueuePositionRequest:
		out = append(out, Out{from, f.queueInfo(from)})
	}
	return out
}

// Media handles a media packet from a member: it says whether the packet goes on to the others. Media from the talker
// keeps their turn alive; media from anyone else is dropped, and they are told to stop (at most once per T8).
func (f *Floor) Media(from string, now time.Time) (forward bool, out []Out) {
	if _, in := f.members[from]; !in {
		return false, nil
	}
	if from == f.talker {
		if f.state == Taken && !f.running(tStopTalking) {
			f.start(tStopTalking, now, f.cfg.StopTalking) // the first packet of the turn
		}
		f.stop(tGrantedRepeat) // they heard the grant
		f.start(tEndOfMedia, now, f.cfg.EndOfMedia)
		return true, nil
	}
	if last, told := f.toldToStop[from]; told && now.Sub(last) < f.cfg.RevokeRepeat {
		return false, nil
	}
	f.toldToStop[from] = now
	return false, []Out{{from, f.revokeMsg(RevokeNoPermission)}}
}

// NextDeadline says when the next timer fires; Expire must be called then.
func (f *Floor) NextDeadline() (time.Time, bool) {
	_, at, ok := f.earliest()
	return at, ok
}

// Expire fires every timer due by now, earliest first, as if each had fired on time. inactive reports that T4 fired:
// the floor was idle for the call's hang time, and the call may be released.
func (f *Floor) Expire(now time.Time) (out []Out, inactive bool) {
	for {
		t, at, ok := f.earliest()
		if !ok || at.After(now) {
			return out, inactive
		}
		f.due[t] = time.Time{}
		switch t {
		case tEndOfMedia: // the talker went quiet: the turn is over (§6.3.4.4.3, §6.3.4.5.6)
			if f.state != Idle {
				out = append(out, f.enterIdle(at)...)
			}
		case tStopTalking: // talked too long (§6.3.4.4.4)
			if f.state == Taken {
				out = append(out, f.revoke(RevokeBurstTooLong, at)...)
			}
		case tStopGrace: // revoked and still not released (§6.3.4.5.5)
			if f.state == PendingRevoke {
				out = append(out, f.enterIdle(at)...)
			}
		case tInactivity: // §6.3.4.3.5: the call decides; the timer runs again in case it stays
			if f.state == Idle {
				inactive = true
				f.start(tInactivity, at, f.cfg.Inactivity)
			}
		case tIdleRepeat: // §6.3.4.3.4
			if f.state == Idle && f.idleSent < f.cfg.IdleRepeats {
				f.idleSent++
				f.seq++
				out = append(out, f.toAll("", f.idleMsg())...)
				f.start(tIdleRepeat, at, f.cfg.IdleRepeat)
			}
		case tRevokeRepeat: // §6.3.5.6.3
			if f.state == PendingRevoke {
				out = append(out, Out{f.talker, f.revokeMsg(f.revokeCause)})
				f.start(tRevokeRepeat, at, f.cfg.RevokeRepeat)
			}
		case tGrantedRepeat: // §6.3.4.4.9
			if f.state == Taken && f.grantedSent < f.cfg.GrantedRepeats {
				f.grantedSent++
				out = append(out, Out{f.talker, f.grantedMsg(f.secondsLeft(at))})
				f.start(tGrantedRepeat, at, f.cfg.GrantedRepeat)
			}
		}
	}
}

// request handles a Floor Request (§6.3.4.3.3 when idle; §6.3.4.4.7, §6.3.4.4.8 and §6.3.5.4.4 when taken).
func (f *Floor) request(p Participant, m Message, now time.Time) []Out {
	prio := f.effectivePriority(p, m)
	switch {
	case p.ReceiveOnly:
		return []Out{{p.ID, f.denyMsg(DenyReceiveOnly)}}
	case f.state == Idle && len(f.members) == 1:
		return []Out{{p.ID, f.denyMsg(DenyOnlyOneParticipant)}}
	case f.state == Idle:
		return f.grant(p.ID, prio, false, now)
	case p.ID == f.talker:
		if f.state == Taken { // asked again: the grant again, with the time left
			return []Out{{p.ID, f.grantedMsg(f.secondsLeft(now))}}
		}
		return nil
	case f.state == Taken && f.preempts(prio):
		f.queue = append([]request{{p.ID, prio}}, f.without(p.ID)...) // in front of everyone (§6.3.4.4.7 2e)
		out := f.revoke(RevokePreempted, now)
		if p.Queueing {
			out = append(out, Out{p.ID, f.queueInfo(p.ID)})
		}
		return out
	case p.Queueing && f.cfg.QueueLimit > 0:
		if !f.enqueue(p.ID, prio) {
			return []Out{{p.ID, f.denyMsg(DenyQueueFull)}}
		}
		return []Out{{p.ID, f.queueInfo(p.ID)}}
	}
	return []Out{{p.ID, f.denyMsg(DenyAnotherHasPermission)}}
}

// release handles a Floor Release: the talker gives up the floor (§6.3.4.4.6, §6.3.4.5.4); anyone else gives up their
// place in the queue and is told who talks (§6.3.5.4.5).
func (f *Floor) release(p Participant, now time.Time) []Out {
	if p.ID == f.talker {
		return f.enterIdle(now)
	}
	f.unqueue(p.ID)
	if f.state == Idle {
		return nil
	}
	f.seq++
	return []Out{{p.ID, f.takenMsg()}}
}

// grant gives the floor to id (§6.3.4.4.2): Floor Granted to them, Floor Taken to everyone else.
func (f *Floor) grant(id string, prio uint8, fromQueue bool, now time.Time) []Out {
	f.stopAll()
	f.state, f.talker, f.priority = Taken, id, prio
	f.audioSSRC = f.freshSSRC()
	f.start(tEndOfMedia, now, f.cfg.EndOfMedia)
	f.grantedSent = 0
	if fromQueue { // a queued client may have stopped listening: say it again until their media comes
		f.grantedSent = 1
		f.start(tGrantedRepeat, now, f.cfg.GrantedRepeat)
	}
	out := []Out{{id, f.grantedMsg(f.cfg.StopTalking)}}
	f.seq++
	return append(out, f.toAll(id, f.takenMsg())...)
}

// revoke tells the talker to stop (§6.3.4.5.2) and gives them T3 to do so.
func (f *Floor) revoke(cause uint16, now time.Time) []Out {
	f.stop(tEndOfMedia)
	f.stop(tStopTalking)
	f.stop(tGrantedRepeat)
	f.state, f.revokeCause = PendingRevoke, cause
	out := []Out{{f.talker, f.revokeMsg(cause)}}
	if f.cfg.StopGrace <= 0 { // no grace (audio cut-in): the floor moves on at once
		return append(out, f.enterIdle(now)...)
	}
	f.start(tStopGrace, now, f.cfg.StopGrace)
	f.start(tRevokeRepeat, now, f.cfg.RevokeRepeat)
	return out
}

// enterIdle ends the turn (§6.3.4.3.2): the next queued request gets the floor; with none, everyone hears Floor Idle.
func (f *Floor) enterIdle(now time.Time) []Out {
	f.stopAll()
	f.talker, f.priority, f.audioSSRC = "", 0, 0
	if len(f.queue) > 0 {
		next := f.queue[0]
		f.queue = f.queue[1:]
		return f.grant(next.id, next.priority, true, now)
	}
	f.state = Idle
	f.seq++
	f.idleSent = 1
	f.start(tIdleRepeat, now, f.cfg.IdleRepeat)
	f.start(tInactivity, now, f.cfg.Inactivity)
	return f.toAll("", f.idleMsg())
}

// effectivePriority is the request's priority, capped at what the member negotiated; the default when they negotiated
// none or named none (§6.3.5.4.4 1a).
func (f *Floor) effectivePriority(p Participant, m Message) uint8 {
	if p.MaxPriority != nil && m.Priority != nil {
		return max(min(*m.Priority, *p.MaxPriority), p.Priority) // never below what the server gave them
	}
	if p.Priority != 0 {
		return p.Priority
	}
	return f.cfg.DefaultPriority
}

// SetPolicy changes the call's Floor Indicator and pre-emption level while it runs (a call that becomes an
// emergency call, TS 24.379 §10.1.1.2.1.3). Messages sent from now on carry the new indicator.
func (f *Floor) SetPolicy(indicator uint16, preemptPriority uint8) {
	f.cfg.Indicator, f.cfg.PreemptPriority = indicator, preemptPriority
}

// preempts says whether a request of priority prio takes the floor from the talker (the local policy of §4.1.1.4).
func (f *Floor) preempts(prio uint8) bool {
	return f.cfg.PreemptPriority > 0 && prio >= f.cfg.PreemptPriority && prio > f.priority
}

// enqueue puts id's request in the queue by priority, after the requests of the same or higher priority, so equal
// priorities are served in the order they came. A member asking again moves to their new place. It reports false
// when the queue is full.
func (f *Floor) enqueue(id string, prio uint8) bool {
	q := f.without(id)
	if len(q) >= f.cfg.QueueLimit {
		return false
	}
	at := len(q)
	for i, r := range q {
		if r.priority < prio {
			at = i
			break
		}
	}
	q = append(q, request{})
	copy(q[at+1:], q[at:])
	q[at] = request{id, prio}
	f.queue = q
	return true
}

// without returns the queue without id's request (in a new slice: f.queue is left as it is).
func (f *Floor) without(id string) []request {
	q := make([]request, 0, len(f.queue)+1)
	for _, r := range f.queue {
		if r.id != id {
			q = append(q, r)
		}
	}
	return q
}

func (f *Floor) unqueue(id string) { f.queue = f.without(id) }

// queueInfo is a Floor Queue Position Info for id: their place (1 = next) and priority, or "not queued".
func (f *Floor) queueInfo(id string) Message {
	info := QueueInfo{Position: NotQueued}
	for i, r := range f.queue {
		if r.id == id {
			info = QueueInfo{Position: uint8(min(i+1, 253)), Priority: r.priority}
			break
		}
	}
	return f.msg(Message{Subtype: FloorQueuePositionInfo, Queue: &info})
}

// secondsLeft is the talker's remaining time, in whole seconds rounded up: all of T2 before their first packet.
func (f *Floor) secondsLeft(now time.Time) time.Duration {
	if !f.running(tStopTalking) {
		return f.cfg.StopTalking
	}
	left := f.due[tStopTalking].Sub(now)
	return (left + time.Second - 1).Truncate(time.Second)
}

// toAll is m to every member except one ("" = no one excepted).
func (f *Floor) toAll(except string, m Message) []Out {
	out := make([]Out, 0, len(f.order))
	for _, id := range f.order {
		if id != except {
			out = append(out, Out{id, m})
		}
	}
	return out
}

// The messages the server sends (§8.2.4 ff), with the fields this server fills.

func (f *Floor) grantedMsg(duration time.Duration) Message {
	return f.msg(Message{
		Subtype:     FloorGranted,
		Duration:    U16(uint16(duration / time.Second)),
		Priority:    U8(f.priority),
		GrantedSSRC: U32(f.audioSSRC),
	})
}

func (f *Floor) takenMsg() Message {
	return f.msg(Message{
		Subtype:             FloorTaken,
		GrantedParty:        f.talker,
		PermissionToRequest: Bool(f.cfg.Indicator&IndicatorBroadcast == 0),
		Sequence:            U16(f.seq),
		GrantedSSRC:         U32(f.audioSSRC),
	})
}

func (f *Floor) idleMsg() Message {
	return f.msg(Message{Subtype: FloorIdle, Sequence: U16(f.seq)})
}

func (f *Floor) denyMsg(cause uint16) Message {
	return f.msg(Message{Subtype: FloorDeny, RejectCause: U16(cause)})
}

func (f *Floor) revokeMsg(cause uint16) Message {
	return f.msg(Message{Subtype: FloorRevoke, RejectCause: U16(cause)})
}

// msg adds what every message from this server carries: its SSRC, and the call's Floor Indicator when the call is
// not a normal one.
func (f *Floor) msg(m Message) Message {
	m.SSRC = f.ssrc
	if f.cfg.Indicator != 0 {
		m.Indicator = U16(f.cfg.Indicator)
	}
	return m
}

// freshSSRC is a new random SSRC for the talker's media: not 0, not the server's own.
func (f *Floor) freshSSRC() uint32 {
	for {
		s := f.newSSRC()
		if _, used := f.usedSSRC[s]; s == 0 || s == f.ssrc || used {
			continue
		}
		if f.usedSSRC == nil {
			f.usedSSRC = make(map[uint32]struct{})
		}
		f.usedSSRC[s] = struct{}{}
		return s
	}
}

func (f *Floor) start(t timer, now time.Time, d time.Duration) {
	if d <= 0 {
		f.due[t] = time.Time{}
		return
	}
	f.due[t] = now.Add(d)
}

func (f *Floor) stop(t timer)         { f.due[t] = time.Time{} }
func (f *Floor) running(t timer) bool { return !f.due[t].IsZero() }

// earliest is the timer that fires first, and when.
func (f *Floor) earliest() (timer, time.Time, bool) {
	best, at := timer(-1), time.Time{}
	for t, d := range f.due {
		if !d.IsZero() && (at.IsZero() || d.Before(at)) {
			best, at = timer(t), d
		}
	}
	return best, at, best >= 0
}

// stopAll stops every timer of a turn and of the idle floor; a new state starts the ones it needs.
func (f *Floor) stopAll() {
	for t := range f.due {
		f.due[t] = time.Time{}
	}
}
