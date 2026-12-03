// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package arbiter

import (
	"reflect"
	"testing"
	"time"
)

const (
	alice    = "sip:alice@mcx"
	bob      = "sip:bob@mcx"
	carol    = "sip:carol@mcx"
	dan      = "sip:dan@mcx"
	eve      = "sip:eve@mcx"
	serverID = 0x5E5E5E5E
)

var t0 = time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)

// sec is t0 plus s seconds: the test's clock.
func sec(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

func member(id string) Participant { return Participant{ID: id} }
func queuer(id string) Participant { return Participant{ID: id, Queueing: true} }

// newFloor is a floor at t0 with members joined; the talkers' SSRCs are 0xA0000001, 0xA0000002 ... in grant order.
func newFloor(cfg Config, members ...Participant) *Floor {
	f := NewFloor(cfg, serverID, t0)
	n := uint32(0)
	f.newSSRC = func() uint32 { n++; return 0xA0000000 + n }
	for _, p := range members {
		f.Join(p)
	}
	return f
}

// to is what out sends to id.
func to(out []Out, id string) []Message {
	var ms []Message
	for _, o := range out {
		if o.To == id {
			ms = append(ms, o.Msg)
		}
	}
	return ms
}

// one is the only message out sends to id, which must be of type want.
func one(t *testing.T, out []Out, id string, want Subtype) Message {
	t.Helper()
	ms := to(out, id)
	if len(ms) != 1 || ms[0].Subtype != want {
		t.Fatalf("%s got %v, want one %v", id, subtypes(ms), want)
	}
	if ms[0].SSRC != serverID {
		t.Fatalf("%v to %s carries SSRC %X, not the server's", want, id, ms[0].SSRC)
	}
	return ms[0]
}

func subtypes(ms []Message) []string {
	s := make([]string, len(ms))
	for i, m := range ms {
		s[i] = m.Subtype.String()
	}
	return s
}

func count(out []Out, id string, st Subtype) int {
	n := 0
	for _, m := range to(out, id) {
		if m.Subtype == st {
			n++
		}
	}
	return n
}

func cause(t *testing.T, m Message, want uint16) {
	t.Helper()
	if m.RejectCause == nil || *m.RejectCause != want {
		t.Fatalf("%v with cause %v, want %d", m.Subtype, m.RejectCause, want)
	}
}

func ask(f *Floor, id string, at float64) []Out {
	return f.Receive(id, Message{Subtype: FloorRequest}, sec(at))
}

func release(f *Floor, id string, at float64) []Out {
	return f.Receive(id, Message{Subtype: FloorRelease}, sec(at))
}

func TestRequestOnAnIdleFloorGrantsItAndTellsTheOthers(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob), member(carol)) // the joins used sequence numbers 1-3
	out := ask(f, alice, 0)

	g := one(t, out, alice, FloorGranted)
	if *g.Duration != 30 || *g.Priority != 1 || *g.GrantedSSRC != 0xA0000001 {
		t.Fatalf("Floor Granted %+v: want 30 s, priority 1, SSRC A0000001", g)
	}
	for _, id := range []string{bob, carol} {
		tk := one(t, out, id, FloorTaken)
		if tk.GrantedParty != alice || !*tk.PermissionToRequest || *tk.GrantedSSRC != 0xA0000001 || *tk.Sequence != 4 {
			t.Fatalf("Floor Taken to %s: %+v", id, tk)
		}
	}
	if f.State() != Taken || f.Talker() != alice {
		t.Fatalf("floor %v, talker %q", f.State(), f.Talker())
	}
}

func TestRequestsThatCannotBeGranted(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice))
	cause(t, one(t, ask(f, alice, 0), alice, FloorDeny), DenyOnlyOneParticipant)

	f = newFloor(DefaultConfig(), member(alice), Participant{ID: bob, ReceiveOnly: true})
	cause(t, one(t, ask(f, bob, 0), bob, FloorDeny), DenyReceiveOnly)
	if f.State() != Idle {
		t.Fatalf("floor %v after denied requests", f.State())
	}
}

// While alice talks: bob cannot queue and is denied; carol and dan queue, dan ahead by priority; eve finds it full.
func TestRequestsWhileTakenAreDeniedOrQueuedByPriority(t *testing.T) {
	cfg := DefaultConfig()
	cfg.QueueLimit = 2
	f := newFloor(cfg, member(alice), member(bob), queuer(carol), Participant{ID: dan, Queueing: true, MaxPriority: U8(9)}, queuer(eve))
	ask(f, alice, 0)

	cause(t, one(t, ask(f, bob, 1), bob, FloorDeny), DenyAnotherHasPermission)

	q := one(t, ask(f, carol, 2), carol, FloorQueuePositionInfo)
	if *q.Queue != (QueueInfo{Position: 1, Priority: 1}) {
		t.Fatalf("carol queued %+v, want position 1 at priority 1", *q.Queue)
	}
	q = one(t, f.Receive(dan, Message{Subtype: FloorRequest, Priority: U8(5)}, sec(3)), dan, FloorQueuePositionInfo)
	if *q.Queue != (QueueInfo{Position: 1, Priority: 5}) {
		t.Fatalf("dan queued %+v, want position 1 at priority 5", *q.Queue)
	}
	q = one(t, f.Receive(carol, Message{Subtype: FloorQueuePositionRequest}, sec(4)), carol, FloorQueuePositionInfo)
	if q.Queue.Position != 2 {
		t.Fatalf("carol at %d after dan, want 2", q.Queue.Position)
	}
	cause(t, one(t, ask(f, eve, 5), eve, FloorDeny), DenyQueueFull)

	q = one(t, f.Receive(bob, Message{Subtype: FloorQueuePositionRequest}, sec(6)), bob, FloorQueuePositionInfo)
	if q.Queue.Position != NotQueued {
		t.Fatalf("bob, never queued, is at %d", q.Queue.Position)
	}
	if got := f.Queue(); !reflect.DeepEqual(got, []string{dan, carol}) {
		t.Fatalf("queue %v", got)
	}
}

// A priority above the talker's but under the pre-emption level only queues; one at the level revokes the talker.
func TestPreemptionRevokesTheTalkerAndPutsTheRequesterFirst(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PreemptPriority = 100
	dispatcher := Participant{ID: dan, Queueing: true, MaxPriority: U8(200)}
	f := newFloor(cfg, member(alice), queuer(carol), dispatcher, Participant{ID: bob, Queueing: true})
	ask(f, alice, 0)
	ask(f, carol, 1)

	// bob asks for 250 but negotiated no priority: he gets the default and waits behind carol
	out := f.Receive(bob, Message{Subtype: FloorRequest, Priority: U8(250)}, sec(2))
	one(t, out, bob, FloorQueuePositionInfo)
	f.Receive(dan, Message{Subtype: FloorRequest, Priority: U8(50)}, sec(3)) // above alice, under 100: queued
	if f.State() != Taken {
		t.Fatalf("floor %v after a request under the pre-emption level", f.State())
	}

	out = f.Receive(dan, Message{Subtype: FloorRequest, Priority: U8(150)}, sec(4))
	cause(t, one(t, out, alice, FloorRevoke), RevokePreempted)
	if q := one(t, out, dan, FloorQueuePositionInfo); q.Queue.Position != 1 {
		t.Fatalf("dispatcher at %d, want 1", q.Queue.Position)
	}
	if got := f.Queue(); !reflect.DeepEqual(got, []string{dan, carol, bob}) {
		t.Fatalf("queue %v", got)
	}

	out = release(f, alice, 5)
	if g := one(t, out, dan, FloorGranted); *g.Priority != 150 {
		t.Fatalf("dispatcher granted at priority %d, want 150", *g.Priority)
	}
	if f.Talker() != dan || count(out, alice, FloorIdle) != 0 {
		t.Fatalf("talker %q; alice got %v", f.Talker(), subtypes(to(out, alice)))
	}
}

// Audio cut-in: no grace, so the floor moves to the pre-empting request at once.
func TestNoGraceMovesTheFloorAtOnce(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PreemptPriority, cfg.StopGrace = 100, 0
	f := newFloor(cfg, member(alice), Participant{ID: dan, MaxPriority: U8(200)})
	ask(f, alice, 0)
	out := f.Receive(dan, Message{Subtype: FloorRequest, Priority: U8(200)}, sec(1))
	one(t, out, dan, FloorGranted)
	if ms := to(out, alice); len(ms) != 2 || ms[0].Subtype != FloorRevoke || ms[1].Subtype != FloorTaken {
		t.Fatalf("alice got %v, want Floor Revoke then Floor Taken", subtypes(ms))
	}
}

// Releasing hands the floor to the head of the queue without passing through idle; the grant is repeated (T20, C20)
// until the new talker's media shows they heard it.
func TestReleaseGrantsTheNextInTheQueueAndRepeatsTheGrant(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob), queuer(carol))
	ask(f, alice, 0)
	ask(f, carol, 1)

	out := release(f, alice, 2)
	one(t, out, carol, FloorGranted)
	one(t, out, alice, FloorTaken)
	one(t, out, bob, FloorTaken)

	grants := 1
	for s := 2.5; s <= 5.5; s += 0.5 {
		out, _ := f.Expire(sec(s))
		grants += count(out, carol, FloorGranted)
	}
	if grants != 3 { // C20: 3 in all, at 2, 3 and 4 s
		t.Fatalf("Floor Granted sent %d times, want 3", grants)
	}

	// the same again, but carol talks at once: the grant is not repeated
	f = newFloor(DefaultConfig(), member(alice), queuer(carol))
	ask(f, alice, 0)
	ask(f, carol, 1)
	release(f, alice, 2)
	f.Media(carol, sec(2.2))
	if out, _ := f.Expire(sec(3.5)); count(out, carol, FloorGranted) != 0 {
		t.Fatal("Floor Granted repeated after carol's media")
	}
}

func TestOnlyTheTalkersMediaIsForwarded(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)

	if fwd, out := f.Media(alice, sec(0.1)); !fwd || out != nil {
		t.Fatalf("alice's media: forward %v, %v", fwd, out)
	}
	fwd, out := f.Media(bob, sec(0.2))
	if fwd {
		t.Fatal("bob's media forwarded without the floor")
	}
	cause(t, one(t, out, bob, FloorRevoke), RevokeNoPermission)
	if _, out := f.Media(bob, sec(0.7)); out != nil {
		t.Fatal("bob told to stop again within T8")
	}
	if _, out := f.Media(bob, sec(1.2)); count(out, bob, FloorRevoke) != 1 {
		t.Fatal("bob not told to stop again after T8")
	}
	if fwd, out := f.Media("sip:stranger@mcx", sec(1.3)); fwd || out != nil {
		t.Fatal("a stranger's media was handled")
	}
}

// T1: four seconds after the talker's last packet, the turn ends and everyone hears Floor Idle.
func TestSilenceEndsTheTurn(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)
	f.Media(alice, sec(1))
	f.Media(alice, sec(2))

	if out, _ := f.Expire(sec(5.9)); len(out) != 0 || f.State() != Taken {
		t.Fatalf("at 5.9 s: %v, floor %v", out, f.State())
	}
	out, _ := f.Expire(sec(6))
	one(t, out, alice, FloorIdle)
	one(t, out, bob, FloorIdle)
	if f.State() != Idle || f.Talker() != "" {
		t.Fatalf("floor %v, talker %q", f.State(), f.Talker())
	}
}

// T2, T8, T3: alice talks without pause. Her turn is 30 s from her first packet (1 s); then Floor Revoke, repeated
// each second; after 3 s of grace the floor is idle, and her media is dropped.
func TestTalkingTooLongIsRevoked(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)

	var revokes []float64
	idleAt, droppedAt := 0.0, 0.0
	for s := 1.0; s <= 36; s += 0.5 {
		fwd, _ := f.Media(alice, sec(s))
		if !fwd && droppedAt == 0 {
			droppedAt = s
		}
		out, _ := f.Expire(sec(s))
		for _, m := range to(out, alice) {
			if m.Subtype == FloorRevoke {
				cause(t, m, RevokeBurstTooLong)
				revokes = append(revokes, s)
			}
		}
		if count(out, bob, FloorIdle) > 0 && idleAt == 0 {
			idleAt = s
		}
	}
	if !reflect.DeepEqual(revokes, []float64{31, 32, 33}) || idleAt != 34 || droppedAt != 34.5 {
		t.Fatalf("revoked at %v, idle at %v, dropped from %v; want [31 32 33], 34, 34.5", revokes, idleAt, droppedAt)
	}
}

func TestARevokedTalkerWhoReleasesFreesTheFloorAtOnce(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)
	for s := 1.0; s <= 31; s++ {
		f.Media(alice, sec(s))
		f.Expire(sec(s))
	}
	if f.State() != PendingRevoke {
		t.Fatalf("floor %v at 31 s", f.State())
	}
	one(t, release(f, alice, 31.5), bob, FloorIdle)
	if next, _ := f.NextDeadline(); f.State() != Idle || !next.Equal(sec(32.5)) {
		t.Fatalf("floor %v, next timer %v; want idle, Floor Idle again at 32.5 s", f.State(), next.Sub(t0))
	}
}

// T7, C7: Floor Idle goes out 10 times in all, a second apart, each with the next sequence number.
func TestFloorIdleIsRepeated(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)
	out := release(f, alice, 0)
	seqs := []uint16{*one(t, out, bob, FloorIdle).Sequence}
	for s := 1.0; s <= 15; s++ {
		out, _ := f.Expire(sec(s))
		for _, m := range to(out, bob) {
			seqs = append(seqs, *m.Sequence)
		}
	}
	if len(seqs) != 10 {
		t.Fatalf("Floor Idle sent %d times, want 10", len(seqs))
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			t.Fatalf("sequence numbers %v", seqs)
		}
	}
}

// T4: an idle floor says every 30 s that the call may end; a talking floor does not.
func TestInactivityIsReported(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	for _, c := range []struct {
		at   float64
		want bool
	}{{29, false}, {30, true}, {59, false}, {60, true}} {
		if _, inactive := f.Expire(sec(c.at)); inactive != c.want {
			t.Fatalf("at %v s: inactive %v", c.at, inactive)
		}
	}
	ask(f, alice, 61)
	for s := 61.0; s <= 85; s++ {
		f.Media(alice, sec(s))
		if _, inactive := f.Expire(sec(s)); inactive {
			t.Fatalf("inactive at %v s while alice talks", s)
		}
	}
}

func TestTheTalkerAskingAgainGetsTheTimeLeft(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)
	if g := one(t, ask(f, alice, 0.5), alice, FloorGranted); *g.Duration != 30 {
		t.Fatalf("before any media: %d s, want all 30", *g.Duration)
	}
	f.Media(alice, sec(1)) // T2 ends at 31 s
	if g := one(t, ask(f, alice, 10.2), alice, FloorGranted); *g.Duration != 21 {
		t.Fatalf("at 10.2 s: %d s left, want 21 (20.8 rounded up)", *g.Duration)
	}
}

func TestAMessageAskingForAnAckGetsOne(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	ask(f, alice, 0)
	out := f.Receive(alice, Message{Subtype: FloorRelease, AckRequested: true}, sec(1))
	ms := to(out, alice)
	if len(ms) != 2 || ms[0].Subtype != FloorAck || ms[1].Subtype != FloorIdle {
		t.Fatalf("alice got %v, want Floor Ack then Floor Idle", subtypes(ms))
	}
	if *ms[0].AckedType != FloorRelease || *ms[0].Source != SourceControlling {
		t.Fatalf("Floor Ack %+v", ms[0])
	}
	if out := f.Receive(bob, Message{Subtype: FloorAck, AckRequested: true}, sec(2)); out != nil {
		t.Fatalf("a Floor Ack was answered: %v", out)
	}
}

func TestJoinTellsTheNewcomerTheFloor(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	one(t, f.Join(member(carol)), carol, FloorIdle)
	ask(f, alice, 0)
	if tk := one(t, f.Join(member(dan)), dan, FloorTaken); tk.GrantedParty != alice {
		t.Fatalf("dan told %q has the floor", tk.GrantedParty)
	}
	// joining again only updates what was negotiated: now carol may queue
	if out := f.Join(queuer(carol)); out != nil {
		t.Fatalf("rejoin sent %v", out)
	}
	one(t, ask(f, carol, 1), carol, FloorQueuePositionInfo)
}

func TestLeavingMovesTheFloorOnAndDropsTheQueuedRequest(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob), queuer(carol), queuer(dan))
	ask(f, alice, 0)
	ask(f, carol, 1)
	ask(f, dan, 2)

	if out := f.Leave(carol, sec(3)); out != nil || !reflect.DeepEqual(f.Queue(), []string{dan}) {
		t.Fatalf("carol left: %v, queue %v", out, f.Queue())
	}
	out := f.Leave(alice, sec(4))
	one(t, out, dan, FloorGranted)
	one(t, out, bob, FloorTaken)
	if len(to(out, alice)) != 0 || f.Talker() != dan {
		t.Fatalf("after alice left: talker %q, alice sent %v", f.Talker(), subtypes(to(out, alice)))
	}
	if out := ask(f, alice, 5); out != nil {
		t.Fatal("a request from someone who left was answered")
	}
	if out := f.Leave(alice, sec(6)); out != nil {
		t.Fatal("leaving twice sent messages")
	}
}

// A queued member who releases gives up their place and is told who talks (§6.3.5.4.5).
func TestReleaseFromTheQueueCancelsTheRequest(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), queuer(carol))
	ask(f, alice, 0)
	ask(f, carol, 1)
	if tk := one(t, release(f, carol, 2), carol, FloorTaken); tk.GrantedParty != alice {
		t.Fatalf("carol told %q talks", tk.GrantedParty)
	}
	one(t, release(f, alice, 3), carol, FloorIdle) // not a grant: her request was cancelled
}

// A broadcast call: listeners may not ask for the floor, and every message says what kind of call it is.
func TestABroadcastCallMarksItsMessages(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Indicator = IndicatorBroadcast
	f := newFloor(cfg, member(alice), member(bob))
	out := ask(f, alice, 0)
	tk := one(t, out, bob, FloorTaken)
	if *tk.PermissionToRequest || tk.Indicator == nil || *tk.Indicator != IndicatorBroadcast {
		t.Fatalf("Floor Taken %+v", tk)
	}
	if g := one(t, out, alice, FloorGranted); g.Indicator == nil {
		t.Fatal("Floor Granted without the Floor Indicator")
	}
}

func TestNextDeadlineIsTheEarliestTimer(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	if next, _ := f.NextDeadline(); !next.Equal(sec(30)) { // T4 from creation
		t.Fatalf("idle floor: next at %v", next.Sub(t0))
	}
	ask(f, alice, 0)
	if next, _ := f.NextDeadline(); !next.Equal(sec(4)) { // T1
		t.Fatalf("granted: next at %v", next.Sub(t0))
	}
	f.Media(alice, sec(1)) // T1 to 5 s, T2 to 31 s
	if next, _ := f.NextDeadline(); !next.Equal(sec(5)) {
		t.Fatalf("talking: next at %v", next.Sub(t0))
	}
}

// Every message the floor makes can be sent: it encodes and decodes to itself.
func TestTheFloorsMessagesEncode(t *testing.T) {
	f := newFloor(DefaultConfig(), member(alice), member(bob))
	for _, o := range ask(f, alice, 0) {
		got, err := Parse(o.Msg.Marshal())
		if err != nil || !reflect.DeepEqual(got, o.Msg) {
			t.Fatalf("%v to %s: %+v, %v", o.Msg.Subtype, o.To, got, err)
		}
	}
}

// An emergency call's initiator outranks the talker because the server gave them the priority: their phone's
// Floor Request names none. The call's messages carry the emergency indicator once the policy says so.
func TestTheServersPriorityPreemptsWithoutThePhoneAskingForIt(t *testing.T) {
	cfg := DefaultConfig()
	f := newFloor(cfg, member(alice), Participant{ID: dan, Priority: 15})
	ask(f, alice, 0)
	f.SetPolicy(IndicatorEmergency, 14)
	out := f.Receive(dan, Message{Subtype: FloorRequest}, sec(1)) // no Priority field at all
	cause(t, one(t, out, alice, FloorRevoke), RevokePreempted)
	out = release(f, alice, 2)
	g := one(t, out, dan, FloorGranted)
	if g.Indicator == nil || *g.Indicator&IndicatorEmergency == 0 {
		t.Fatalf("Floor Granted indicator %v, want the emergency bit", g.Indicator)
	}
	if *g.Priority != 15 {
		t.Fatalf("granted at priority %d, want 15", *g.Priority)
	}
	// a phone that names a priority lower than the server's still gets the server's
	f2 := newFloor(cfg, member(alice), Participant{ID: dan, Priority: 15, MaxPriority: U8(4)})
	f2.SetPolicy(IndicatorEmergency, 14)
	ask(f2, alice, 0)
	out = f2.Receive(dan, Message{Subtype: FloorRequest, Priority: U8(2)}, sec(1))
	cause(t, one(t, out, alice, FloorRevoke), RevokePreempted)
}

// Every grant's audio SSRC is new in the call: under SRTP one SSRC is one index space, and two talk bursts on one
// SSRC could repeat an index, so the same keystream would encrypt two packets.
func TestAnAudioSSRCIsNeverGrantedTwiceInACall(t *testing.T) {
	f := NewFloor(Config{}, serverID, t0)
	draws := []uint32{0x55, 0x55, 0, serverID, 0x55, 0x77}
	f.newSSRC = func() uint32 { s := draws[0]; draws = draws[1:]; return s }
	if a, b := f.freshSSRC(), f.freshSSRC(); a != 0x55 || b != 0x77 {
		t.Fatalf("got %X then %X, want 55 then 77 (a repeat, 0 and the server's SSRC skipped)", a, b)
	}
}
