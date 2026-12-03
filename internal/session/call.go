// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/binary"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
)

// call is one group call. Its loop (run) is the only goroutine that touches the floor and the members: everything
// else — the SIP side joining and leaving, the legs' readers delivering packets — sends it an event. One owner, no
// lock: the floor's state cannot be seen half-changed.
type call struct {
	group     string                       // the call's key in the Manager: the group's identity, or "private:<dialog>"
	kind      Kind                         // fixed when the call starts
	initiator string                       // who started it ("" for a chat call)
	format    Format                       // the call's codec: every member must offer it (the relay forwards, it does not transcode)
	ender     func(c *call, reason string) // asks the Manager to end the call (from its own goroutine)
	urg       Urgency                      // the Manager's view of the urgency (under its lock); the loop has its own
	video     bool                         // an MCVideo call (callSpec.video)
	ssrc      uint32                       // the server's SSRC in the call (its floor messages, its keyframe requests)

	events chan any      // joined, left, received, stop
	done   chan struct{} // closed when the loop has ended

	// owned by the loop
	floor           *arbiter.Floor
	members         map[string]*member // by MC identity
	talker          string             // for the log: the floor's talker after the last event
	state           arbiter.State
	now             func() time.Time
	urgency         Urgency
	hadTwo          bool   // a private call had both parties at some point
	initiatorTalked bool   // a broadcast call's initiator had the floor
	ending          bool   // the Manager was asked to end the call
	heldRequest     string // an initiator alone in their new call: their implicit floor request waits for a listener
	lastKeyframeAsk time.Time
}

// dialect is how the call's floor messages are written: transmission control for a video call.
func (c *call) dialect() arbiter.Dialect {
	if c.video {
		return arbiter.DialectMCVideo
	}
	return arbiter.DialectMCPTT
}

// keyframeEvery bounds the server's keyframe requests to a transmitter: one PLI covers every receiver waiting.
const keyframeEvery = 500 * time.Millisecond

// askKeyframe sends the transmitter a Picture Loss Indication (RFC 4585 §6.3.1): a receiver lost the picture, or a
// new member joined mid-stream, and the H.264 stream decodes only from a keyframe. At most one per keyframeEvery.
func (c *call) askKeyframe(why string) {
	t := c.members[c.floor.Talker()]
	ssrc := c.floor.TalkerSSRC()
	if t == nil || ssrc == 0 || c.now().Sub(c.lastKeyframeAsk) < keyframeEvery {
		return
	}
	c.lastKeyframeAsk = c.now()
	pli := make([]byte, 12)
	pli[0], pli[1], pli[3] = 0x81, 206, 2 // V=2, FMT=1 (PLI), PT=206 (payload-specific feedback), length 2 words
	binary.BigEndian.PutUint32(pli[4:], c.ssrc)
	binary.BigEndian.PutUint32(pli[8:], ssrc)
	if t.media != nil {
		enc, err := t.media.tx.EncryptRTCP(nil, pli, nil)
		if err != nil {
			return
		}
		pli = enc
	}
	if err := t.leg.Send(relay.Control, pli); err == nil {
		logger.PttLog.Debugw("Keyframe asked of the transmitter", "call", c.label(), "why", why)
	}
}

// wantsKeyframe says whether an RTCP compound packet holds a Picture Loss Indication or a Full Intra Request
// (RFC 4585 §6.3.1, RFC 5104 §4.3.1).
func wantsKeyframe(b []byte) bool {
	for len(b) >= 4 {
		size := (int(binary.BigEndian.Uint16(b[2:4])) + 1) * 4
		if b[0]>>6 != 2 || size > len(b) {
			return false
		}
		if b[1] == 206 && (b[0]&0x1f == 1 || b[0]&0x1f == 4) {
			return true
		}
		b = b[size:]
	}
	return false
}

// member is one participant: their dialog, their leg, and how their packets are written.
type member struct {
	user   string
	dialog string
	leg    *relay.Leg
	pt     uint8 // the payload type number this member uses for the call's format
	floor  FloorParams
	answer []byte // the SDP answer they got: a re-INVITE in the same dialog gets it again
	call   *call

	implicit    bool  // the join asks for the floor (an initiator; or the client's mc_implicit_request)
	receiveOnly bool  // listens only (a broadcast call's members)
	priority    uint8 // their floor priority when a request names none (the server's decision); 0 = default

	media, floorKeys *srtpPair // SRTP of their voice and floor control (crypto.go); nil = in the clear
}

type (
	joined   struct{ m *member }
	left     struct{ m *member }
	received struct {
		m *member
		p relay.Packet
	}
	stop   struct{ reason string }
	urgent struct { // the call becomes an emergency (or imminent peril) call: user gets that call's priority
		u    Urgency
		user string
	}
	calm struct{} // the emergency was ended: the call is a normal call again
)

// callSpec is what a new call is: its key, kind, initiator and urgency.
type callSpec struct {
	key       string
	kind      Kind
	initiator string
	urgency   Urgency
	video     bool // an MCVideo call: H.264, transmission control (TS 24.581), keyframe requests
}

func newCall(spec callSpec, format Format, cfg arbiter.Config, serverSSRC uint32, now func() time.Time,
	ender func(*call, string)) *call {
	cfg.Indicator = indicator(spec.kind, spec.urgency)
	if p := spec.urgency.preempt(); p != 0 {
		cfg.PreemptPriority = p
	}
	return &call{
		group: spec.key, kind: spec.kind, initiator: spec.initiator, format: format, ender: ender, video: spec.video,
		ssrc:    serverSSRC,
		events:  make(chan any, 256),
		done:    make(chan struct{}),
		floor:   arbiter.NewFloor(cfg, serverSSRC, now()),
		members: map[string]*member{},
		now:     now,
		urgency: spec.urgency,
	}
}

// end asks the Manager to end the call (once): its members are told by the edge (a BYE), the loop then stops.
func (c *call) end(reason string) {
	if c.ending || c.ender == nil {
		return
	}
	c.ending = true
	c.ender(c, reason)
}

// send gives the loop an event; once the loop has ended the event is dropped, so a late reader never blocks.
func (c *call) send(ev any) {
	select {
	case c.events <- ev:
	case <-c.done:
	}
}

func (c *call) run() {
	defer close(c.done)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		if next, ok := c.floor.NextDeadline(); ok {
			timer.Reset(max(0, next.Sub(c.now())))
		} else {
			timer.Stop()
		}
		select {
		case ev := <-c.events:
			switch e := ev.(type) {
			case joined:
				c.join(e.m)
			case left:
				c.leave(e.m)
			case received:
				c.receive(e.m, e.p)
			case urgent:
				c.raise(e.u, e.user)
			case calm:
				c.calm()
			case stop:
				for _, m := range c.members {
					m.leg.Close()
				}
				logger.PttLog.Infow("Call ended", "call", c.label(), "kind", c.kind, "why", e.reason)
				return
			}
		case <-timer.C:
			out, inactive := c.floor.Expire(c.now())
			c.deliver(out)
			if inactive {
				logger.PttLog.Debugw("Call idle for its hang time", "call", c.label(), "members", len(c.members))
				if c.kind != Chat { // a chat call lasts while anyone is in it; the others end when nobody talks
					c.end("nobody talked for the hang time")
				}
			}
		}
		c.logFloor()
		c.checkBroadcast()
	}
}

// label names the call in the log: the group, or "private" (a private call's key holds a dialog).
func (c *call) label() string {
	if c.kind == Private {
		return "private"
	}
	return c.group
}

// raise makes the call urgent (never less urgent): its floor messages say so, and user's requests outrank others.
func (c *call) raise(u Urgency, user string) {
	if u > c.urgency {
		c.urgency = u
		c.floor.SetPolicy(indicator(c.kind, u), u.preempt())
		logger.PttLog.Warnw("Call raised", "call", c.label(), "urgency", u, "by", logger.MaskIdentity(user))
	}
	if m := c.members[user]; m != nil && u.priority() > m.priority {
		m.priority = u.priority()
		c.deliver(c.floor.Join(c.participant(m))) // the same member, with the new priority
	}
}

// calm makes an emergency (or imminent peril) call a normal call again: the emergency was ended. Every member's
// floor priority goes back to the call's default, and the next floor message carries the normal Floor Indicator.
func (c *call) calm() {
	if c.urgency == Normal {
		return
	}
	c.urgency = Normal
	c.floor.SetPolicy(indicator(c.kind, Normal), Normal.preempt())
	for _, m := range c.members {
		if m.priority > 0 {
			m.priority = 0
			c.deliver(c.floor.Join(c.participant(m))) // the same member, with the default priority
		}
	}
	logger.PttLog.Warnw("Call back to normal: the emergency was ended", "call", c.label())
}

// checkBroadcast ends a broadcast call once its initiator has talked and let go of the floor.
func (c *call) checkBroadcast() {
	if c.kind != Broadcast {
		return
	}
	if c.state == arbiter.Taken && c.talker == c.initiator {
		c.initiatorTalked = true
	}
	if c.initiatorTalked && c.state == arbiter.Idle {
		c.end("the broadcast is over")
	}
}

func (c *call) participant(m *member) arbiter.Participant {
	return arbiter.Participant{ID: m.user, Queueing: m.floor.Queueing, ReceiveOnly: m.receiveOnly, Priority: m.priority}
}

func (c *call) join(m *member) {
	c.members[m.user] = m
	if len(c.members) >= 2 {
		c.hadTwo = true
	}
	c.deliver(c.floor.Join(c.participant(m)))
	logger.PttLog.Infow("Member joined the call", "call", c.label(), "kind", c.kind, "user", logger.MaskIdentity(m.user),
		"members", len(c.members))
	switch {
	case (m.floor.ImplicitRequest || m.implicit) && len(c.members) == 1 && c.kind != Chat:
		// the initiator of a call that invites people is alone until the first invitee answers: the floor would be
		// refused (only one participant), so the request waits for that answer
		c.heldRequest = m.user
	case m.floor.ImplicitRequest || m.implicit: // joining by pressing the PTT button: the join asks for the floor too
		c.deliver(c.floor.Receive(m.user, arbiter.Message{Subtype: arbiter.FloorRequest}, c.now()))
	}
	if c.video && c.floor.Talker() != "" && c.floor.Talker() != m.user {
		c.askKeyframe("a member joined") // the newcomer sees nothing until the next keyframe
	}
	if h := c.heldRequest; h != "" && h != m.user && c.members[h] != nil {
		c.heldRequest = ""
		c.deliver(c.floor.Receive(h, arbiter.Message{Subtype: arbiter.FloorRequest}, c.now()))
	}
}

func (c *call) leave(m *member) {
	m.leg.Close()
	if c.members[m.user] != m {
		return // replaced already by a newer join of the same user
	}
	delete(c.members, m.user)
	c.deliver(c.floor.Leave(m.user, c.now()))
	logger.PttLog.Infow("Member left the call", "call", c.label(), "user", logger.MaskIdentity(m.user),
		"members", len(c.members))
	switch {
	case c.kind == Private && c.hadTwo && len(c.members) < 2:
		c.end("the other party left")
	case c.kind == Broadcast && m.user == c.initiator:
		c.end("the broadcaster left")
	}
}

func (c *call) receive(m *member, p relay.Packet) {
	if c.members[m.user] != m {
		return // from a leg that has left
	}
	switch p.Kind {
	case relay.Media:
		if len(p.Data) < 8 || p.Data[0]>>6 != 2 {
			return // not RTP
		}
		if p.Data[1] >= 192 && p.Data[1] <= 223 { // RTCP on the RTP port (RFC 5761): a client's NAT keepalive
			if m.media != nil {
				if _, err := m.media.rx.DecryptRTCP(nil, p.Data, nil); err != nil {
					return
				}
			}
			m.leg.Latch(relay.Media, p.From)
			return
		}
		if len(p.Data) < 12 {
			return
		}
		pkt := p.Data
		if m.media != nil {
			plain, err := m.media.rx.DecryptRTP(nil, p.Data, nil)
			if err != nil {
				return // not from them (a wrong key, a replay, an RTCP keep-alive): dropped
			}
			pkt = plain
		}
		m.leg.Latch(relay.Media, p.From) // only now: the packet is the member's
		forward, out := c.floor.Media(m.user, c.now())
		c.deliver(out)
		if forward {
			c.forward(m, pkt)
		}
	case relay.Floor:
		data := p.Data
		if m.floorKeys != nil {
			plain, err := m.floorKeys.rx.DecryptRTCP(nil, p.Data, nil)
			if err != nil {
				logger.PttLog.Debugw("Floor control packet not authenticated", "user", logger.MaskIdentity(m.user), "error", err)
				return
			}
			data = plain
		}
		m.leg.Latch(relay.Floor, p.From)
		msgs, err := arbiter.ParseAll(data)
		if err != nil {
			logger.PttLog.Debugw("Floor control packet not read", "user", logger.MaskIdentity(m.user), "error", err)
		}
		for _, msg := range msgs {
			if msg.Dialect != c.dialect() {
				continue // floor control in a video call, transmission control in a voice call: not this call's
			}
			c.deliver(c.floor.Receive(m.user, msg, c.now()))
		}
	case relay.Control: // RTCP of the media: a keepalive; in a video call, a receiver's keyframe request
		data := p.Data
		if m.media != nil {
			plain, err := m.media.rx.DecryptRTCP(nil, p.Data, nil)
			if err != nil {
				return
			}
			data = plain
		} else if len(data) < 8 || data[0]>>6 != 2 {
			return
		}
		m.leg.Latch(relay.Control, p.From)
		if c.video && m.user != c.floor.Talker() && wantsKeyframe(data) {
			c.askKeyframe("a receiver lost the picture")
		}
	}
}

// forward sends the talker's RTP packet to every other member, its payload type number changed to each one's own
// for the call's format.
func (c *call) forward(from *member, pkt []byte) {
	var rewritten []byte
	for _, to := range c.members {
		if to == from {
			continue
		}
		b := pkt
		if to.pt != from.pt {
			if rewritten == nil || rewritten[1]&0x7f != to.pt {
				rewritten = append(rewritten[:0], pkt...)
				rewritten[1] = pkt[1]&0x80 | to.pt // keep the marker bit
			}
			b = rewritten
		}
		if to.media != nil { // each member's own key: one sender per key
			enc, err := to.media.tx.EncryptRTP(nil, b, nil)
			if err != nil {
				continue
			}
			b = enc
		}
		_ = to.leg.Send(relay.Media, b) // a lost packet is lost: voice does not wait
	}
}

// deliver sends the floor's messages to their members' floor ports.
func (c *call) deliver(out []arbiter.Out) {
	for _, o := range out {
		if m := c.members[o.To]; m != nil {
			msg := o.Msg
			msg.Dialect = c.dialect()
			b := msg.Marshal()
			if m.floorKeys != nil {
				enc, err := m.floorKeys.tx.EncryptRTCP(nil, b, nil)
				if err != nil {
					continue
				}
				b = enc
			}
			if err := m.leg.Send(relay.Floor, b); err != nil {
				logger.PttLog.Debugw("Floor message not sent", "user", logger.MaskIdentity(o.To), "message", o.Msg.Subtype, "error", err)
			}
		}
	}
}

// logFloor logs when the floor changes hands: who talks, never what is said.
func (c *call) logFloor() {
	state, talker := c.floor.State(), c.floor.Talker()
	if state == c.state && talker == c.talker {
		return
	}
	c.state, c.talker = state, talker
	switch state {
	case arbiter.Taken:
		logger.PttLog.Infow("Floor granted", "group", c.group, "talker", logger.MaskIdentity(talker),
			"queued", len(c.floor.Queue()))
	case arbiter.PendingRevoke:
		logger.PttLog.Infow("Floor being revoked", "group", c.group, "talker", logger.MaskIdentity(talker))
	case arbiter.Idle:
		logger.PttLog.Infow("Floor idle", "group", c.group)
	}
}
