// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
)

// removals records the dialogs the session layer ended on its own (what the edge would BYE).
type removals struct {
	mu sync.Mutex
	d  map[string]string
}

func (r *removals) add(dialog, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.d[dialog] = why
}

func (r *removals) wait(t *testing.T, dialogs ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		all := true
		for _, d := range dialogs {
			if _, ok := r.d[d]; !ok {
				all = false
			}
		}
		r.mu.Unlock()
		if all {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("dialogs %v were not ended (ended: %v)", dialogs, r.d)
}

func newManagerWith(t *testing.T, floor arbiter.Config) (*Manager, *removals) {
	t.Helper()
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob, carol, dan, eve}}})
	if err != nil {
		t.Fatal(err)
	}
	users := directory.NewStore()
	for _, u := range []string{alice, bob, carol, dan, dave} {
		users.Register(u, time.Hour)
	}
	pool, err := relay.NewPool(loopback, 43000, 43999)
	if err != nil {
		t.Fatal(err)
	}
	rm := &removals{d: map[string]string{}}
	m := NewManager(Config{Address: loopback, Floor: floor, OnRemoved: rm.add}, groups, users, pool)
	t.Cleanup(m.Close)
	return m, rm
}

func (c *client) initiate(m *Manager, user, dialog string, info Info) Initiated {
	c.t.Helper()
	in, err := m.Initiate(JoinRequest{Dialog: dialog, User: user, Info: info, Offer: c.offer("mc_queueing", "0 PCMU/8000")})
	if err != nil {
		c.t.Fatalf("%s initiate: %v", user, err)
	}
	c.answered(in.Answer)
	return in
}

func (c *client) answered(answer []byte) {
	c.t.Helper()
	a, err := ParseOffer(answer)
	if err != nil {
		c.t.Fatalf("answer %q: %v", answer, err)
	}
	c.srvMedia, c.srvFloor = a.MediaPort, a.FloorPort
}

// accept is an invited member answering the server's INVITE with their offer.
func (c *client) accept(m *Manager, user, dialog, call string) {
	c.t.Helper()
	answer, err := m.Join(JoinRequest{Dialog: dialog, User: user, Invited: call, Offer: c.offer("mc_queueing", "0 PCMU/8000")})
	if err != nil {
		c.t.Fatalf("%s accept: %v", user, err)
	}
	c.answered(answer)
}

// A pre-arranged group call: the server says whom to invite (signed-in members only), the initiator holds the
// floor as soon as someone listens, and the call ends by itself when nobody talked for the hang time.
func TestAPrearrangedGroupCall(t *testing.T) {
	cfg := arbiter.DefaultConfig()
	cfg.Inactivity = 400 * time.Millisecond
	m, rm := newManagerWith(t, cfg)
	a, b := newClient(t), newClient(t)
	in := a.initiate(m, alice, "d-alice", Info{SessionType: "prearranged", RequestURI: fireTeam})
	sort.Strings(in.Invite)
	if want := []string{bob, carol, dan}; len(in.Invite) != 3 || in.Invite[0] != want[0] || in.Invite[2] != want[2] {
		t.Fatalf("invite %v, want %v (eve is not signed in, dave not a member)", in.Invite, want)
	}
	if in.Info.CallingUser != alice || in.Info.RequestURI != fireTeam || in.Info.SessionType != "prearranged" {
		t.Fatalf("invitation info %+v", in.Info)
	}
	b.accept(m, bob, "d-bob", in.Call)
	a.expect(arbiter.FloorGranted) // the initiator's request waited for a listener
	b.expect(arbiter.FloorTaken)

	// dave was never invited: he cannot slip in
	if _, err := m.Join(JoinRequest{Dialog: "d-dave", User: dave, Invited: in.Call, Offer: newClient(t).offer("", "0 PCMU/8000")}); err == nil {
		t.Fatal("an uninvited user joined")
	}
	a.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	rm.wait(t, "d-alice", "d-bob") // the hang time passed: both get a BYE
}

// A broadcast group call: only the initiator talks; the call ends once they let go of the floor.
func TestABroadcastGroupCall(t *testing.T) {
	m, rm := newManagerWith(t, arbiter.DefaultConfig())
	a, b := newClient(t), newClient(t)
	in := a.initiate(m, alice, "d-alice", Info{SessionType: "prearranged", RequestURI: fireTeam, Broadcast: true})
	if !in.Info.Broadcast {
		t.Fatal("the invitation does not say broadcast")
	}
	b.accept(m, bob, "d-bob", in.Call)
	g := a.expect(arbiter.FloorGranted)
	if g.Indicator == nil || *g.Indicator&arbiter.IndicatorBroadcast == 0 {
		t.Fatalf("indicator %v, want the broadcast bit", g.Indicator)
	}
	b.expect(arbiter.FloorTaken)
	b.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	if d := b.expect(arbiter.FloorDeny); d.RejectCause == nil || *d.RejectCause != arbiter.DenyReceiveOnly {
		t.Fatalf("listener's request: %+v, want deny receive-only", d)
	}
	a.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	rm.wait(t, "d-alice", "d-bob")
}

// An emergency raises the group's running call: the caller's request outranks the talker's, and the floor
// messages carry the emergency indicator.
func TestAnEmergencyTakesTheFloorInTheRunningCall(t *testing.T) {
	m, _ := newManagerWith(t, arbiter.DefaultConfig())
	a, b, c := newClient(t), newClient(t), newClient(t)
	a.join(m, alice, "d-alice", a.offer("mc_queueing", "0 PCMU/8000"))
	b.join(m, bob, "d-bob", b.offer("mc_queueing", "0 PCMU/8000"))
	b.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	b.expect(arbiter.FloorGranted)
	a.expect(arbiter.FloorTaken)

	in := c.initiate(m, carol, "d-carol", Info{SessionType: "prearranged", RequestURI: fireTeam, Emergency: true})
	if !in.Info.Emergency {
		t.Fatal("the invitation does not say emergency")
	}
	if r := b.expect(arbiter.FloorRevoke); r.RejectCause == nil || *r.RejectCause != arbiter.RevokePreempted {
		t.Fatalf("talker: %+v, want revoke (pre-empted)", r)
	}
	b.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	g := c.expect(arbiter.FloorGranted)
	if g.Indicator == nil || *g.Indicator&arbiter.IndicatorEmergency == 0 {
		t.Fatalf("indicator %v, want the emergency bit", g.Indicator)
	}
	// dan is invited into the emergency call; alice and bob are in it already
	if len(in.Invite) != 1 || in.Invite[0] != dan {
		t.Fatalf("invite %v, want [dan]", in.Invite)
	}
}

// Ending the emergency makes the running emergency call a normal call: the next floor message says normal, and the
// raiser's priority no longer takes the floor from a talker.
func TestEndingTheEmergencyMakesTheCallNormal(t *testing.T) {
	m, _ := newManagerWith(t, arbiter.DefaultConfig())
	a, b := newClient(t), newClient(t)
	in := a.initiate(m, alice, "d-alice", Info{SessionType: "prearranged", RequestURI: fireTeam, Emergency: true})
	b.accept(m, bob, "d-bob", in.Call)
	a.expect(arbiter.FloorGranted)
	a.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	b.expect(arbiter.FloorIdle)

	m.EndEmergency(fireTeam)
	m.EndEmergency(fireTeam) // twice: nothing more
	b.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	g := b.expect(arbiter.FloorGranted)
	if g.Indicator == nil || *g.Indicator&arbiter.IndicatorEmergency != 0 || *g.Indicator&arbiter.IndicatorNormal == 0 {
		t.Fatalf("indicator %v, want normal and no emergency bit", g.Indicator)
	}
	a.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest}) // alice's emergency priority is gone: she waits
	if r := b.expectNone(arbiter.FloorRevoke, 400*time.Millisecond); r {
		t.Fatal("the talker was pre-empted after the emergency ended")
	}
	m.EndEmergency("sip:nogroup@" + domain) // no call there: nothing happens
}

// expectNone reports whether a message of type want came within d (false: none came).
func (c *client) expectNone(want arbiter.Subtype, d time.Duration) bool {
	buf := make([]byte, 1500)
	deadline := time.Now().Add(d)
	for {
		_ = c.floor.SetReadDeadline(deadline)
		n, err := c.floor.Read(buf)
		if err != nil {
			return false
		}
		if msg, err := arbiter.Parse(buf[:n]); err == nil && msg.Subtype == want {
			return true
		}
	}
}

// A private call: only the callee may join; when either party leaves, the other's dialog ends too.
func TestAPrivateCall(t *testing.T) {
	m, rm := newManagerWith(t, arbiter.DefaultConfig())
	a, b := newClient(t), newClient(t)
	in := a.initiate(m, alice, "d-alice", Info{SessionType: "private", RequestURI: bob})
	if len(in.Invite) != 1 || in.Invite[0] != bob || in.Info.RequestURI != bob {
		t.Fatalf("private call invites %v (info %+v)", in.Invite, in.Info)
	}
	if _, err := m.Join(JoinRequest{Dialog: "d-carol", User: carol, Invited: in.Call, Offer: newClient(t).offer("", "0 PCMU/8000")}); err == nil {
		t.Fatal("a third user joined the private call")
	}
	b.accept(m, bob, "d-bob", in.Call)
	a.expect(arbiter.FloorGranted)
	m.Leave("d-alice")
	rm.wait(t, "d-bob")
}

func TestPrivateCallsThatAreRefused(t *testing.T) {
	m, _ := newManagerWith(t, arbiter.DefaultConfig())
	o := newClient(t).offer("", "0 PCMU/8000")
	for _, tc := range []struct {
		name string
		to   string
		code int
	}{
		{"not signed in", eve, 480},
		{"to oneself", alice, 488},
		{"no such user", "not a uri", 404},
	} {
		_, err := m.Initiate(JoinRequest{Dialog: "d-" + tc.name, User: alice, Info: Info{SessionType: "private", RequestURI: tc.to}, Offer: o})
		if r, ok := IsRefusal(err); !ok || r.Code != tc.code {
			t.Errorf("%s: %v, want %d", tc.name, err, tc.code)
		}
	}
}

// The <mcpttinfo> the server writes reads back the same, flags included, and escapes what it carries.
func TestInfoMarshalReadsBack(t *testing.T) {
	in := Info{SessionType: "prearranged", RequestURI: fireTeam, CallingUser: "sip:a&b@" + domain, Emergency: true, Broadcast: true}
	got, err := ParseInfo(in.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if got != in {
		t.Fatalf("read back %+v, want %+v", got, in)
	}
	alert := Info{RequestURI: fireTeam, CallingUser: alice, Emergency: true, Alert: true}
	if got, _ := ParseInfo(alert.Marshal()); !got.Alert || got.AlertCancel || !got.Emergency || got.SessionType != "" {
		t.Fatalf("alert read back %+v", got)
	}
	cancel := Info{RequestURI: fireTeam, CallingUser: alice, AlertCancel: true}
	if got, _ := ParseInfo(cancel.Marshal()); got.Alert || !got.AlertCancel {
		t.Fatalf("cancel read back %+v", got)
	}
}

// The media hook (mission critical QoS) hears each member's media come up with both ends' ports, and go down.
func TestTheMediaHookSeesJoinAndLeave(t *testing.T) {
	var mu sync.Mutex
	var events []MediaEvent
	groups, _ := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob}}})
	users := directory.NewStore()
	users.Register(alice, time.Hour)
	pool, _ := relay.NewPool(loopback, 44000, 44099)
	m := NewManager(Config{Address: loopback, Floor: arbiter.DefaultConfig(), OnMedia: func(e MediaEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}}, groups, users, pool)
	t.Cleanup(m.Close)
	a := newClient(t)
	o := a.offer("mc_queueing", "0 PCMU/8000")
	a.join(m, alice, "d-alice", o)
	m.Leave("d-alice")
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || !events[0].Up || events[1].Up || events[1].Dialog != "d-alice" {
		t.Fatalf("events %+v, want up then down", events)
	}
	up := events[0]
	if up.User != alice || up.UERtp != o.MediaPort || up.UEFloor != o.FloorPort || up.ServerRtp == 0 || up.ServerFloor == 0 {
		t.Fatalf("up event %+v", up)
	}
}

// Late entry: a member who comes free (signed in, hung up elsewhere, started listening) is rung into the running
// pre-arranged call of their group, once; one who hung up on it is not, until their own join; one who was busy (486)
// is offered it again once free.
func TestLateEntryRingsAFreeMemberIntoTheRunningCall(t *testing.T) {
	m, _ := newManagerWith(t, arbiter.DefaultConfig())
	a, b := newClient(t), newClient(t)
	in := a.initiate(m, alice, "d-alice", Info{SessionType: "prearranged", RequestURI: fireTeam})
	b.accept(m, bob, "d-bob", in.Call)

	if got := m.LateEntry(carol, nil); len(got) != 0 {
		t.Fatalf("carol is being invited with the call already: offered again %v", got)
	}
	m.NotTaken(in.Call, carol, false) // 486 Busy Here: not now
	got := m.LateEntry(carol, nil)
	if len(got) != 1 || got[0].Call != in.Call || got[0].Info.SessionType != "prearranged" ||
		got[0].Info.CallingUser != alice || got[0].Info.RequestURI != fireTeam || len(got[0].Invite) != 1 {
		t.Fatalf("late entry for carol: %+v", got)
	}
	if again := m.LateEntry(carol, nil); len(again) != 0 {
		t.Fatalf("offered twice: %+v", again)
	}
	newClient(t).accept(m, carol, "d-carol", got[0].Call) // the offer is an invitation she can answer

	// bob hangs up himself: never rung into this call again...
	if !m.HungUp("d-bob") {
		t.Fatal("bob's dialog unknown")
	}
	if got := m.LateEntry(bob, nil); len(got) != 0 {
		t.Fatalf("bob hung up, rung in again: %+v", got)
	}
	// ...until he joins it himself; leaving for another reason (a more urgent call) is not hanging up
	ans, err := m.Join(JoinRequest{Dialog: "d-bob2", User: bob, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: b.offer("mc_queueing", "0 PCMU/8000"), RunningOnly: true})
	if err != nil {
		t.Fatalf("bob joins the running call: %v", err)
	}
	b.answered(ans)
	m.Leave("d-bob2")
	if got := m.LateEntry(bob, nil); len(got) != 1 {
		t.Fatalf("bob left for another reason: not offered again: %+v", got)
	}

	// dave is not a member, eve not signed in
	if len(m.LateEntry(dave, nil)) != 0 || len(m.LateEntry(eve, nil)) != 0 {
		t.Fatal("a non-member or a user not signed in was offered the call")
	}
	// only the groups just started listening to
	m.NotTaken(in.Call, dan, false)
	if got := m.LateEntry(dan, []string{"sip:other@" + domain}); len(got) != 0 {
		t.Fatalf("another group's late entry offered fire team: %+v", got)
	}
	if got := m.LateEntry(dan, []string{fireTeam}); len(got) != 1 {
		t.Fatalf("dan started listening to fire team: %+v", got)
	}
	m.NotTaken(in.Call, dan, true) // 603 Decline: as hanging up
	if got := m.LateEntry(dan, nil); len(got) != 0 {
		t.Fatalf("dan declined, offered again: %+v", got)
	}
}

// Late entry leaves alone chat calls (those who want one join it) and members who switched the group off; a join of
// the running call only never starts one.
func TestLateEntryLeavesChatCallsAndMutedGroups(t *testing.T) {
	m, _ := newManagerWith(t, arbiter.DefaultConfig())
	if _, err := m.Join(JoinRequest{Dialog: "d-x", User: bob, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: newClient(t).offer("mc_queueing", "0 PCMU/8000"), RunningOnly: true}); err == nil {
		t.Fatal("a join of the running call started a call")
	} else if r, ok := IsRefusal(err); !ok || r.Code != 404 {
		t.Fatalf("refusal %v, want 404", err)
	}
	if calls, _ := m.Stats(); calls != 0 {
		t.Fatalf("%d calls after a refused running-only join", calls)
	}
	newClient(t).join(m, alice, "d-alice", newClient(t).offer("mc_queueing", "0 PCMU/8000")) // a chat call
	if got := m.LateEntry(bob, nil); len(got) != 0 {
		t.Fatalf("a chat call was offered: %+v", got)
	}
	m2, _ := newManagerWith(t, arbiter.DefaultConfig())
	m2.cfg.Listens = func(user, group string) (bool, bool) { return user != carol, true }
	in := newClient(t).initiate(m2, alice, "d-a", Info{SessionType: "prearranged", RequestURI: fireTeam})
	m2.NotTaken(in.Call, bob, false)
	if len(m2.LateEntry(bob, nil)) != 1 || len(m2.LateEntry(carol, nil)) != 0 {
		t.Fatal("late entry must follow the members' listening")
	}
}
