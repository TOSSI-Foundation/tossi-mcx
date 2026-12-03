// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
)

const (
	domain   = "mcx.example"
	fireTeam = "sip:fire-team@" + domain
	alice    = "sip:alice@" + domain
	bob      = "sip:bob@" + domain
	carol    = "sip:carol@" + domain
	dan      = "sip:dan@" + domain
	dave     = "sip:dave@" + domain // signed in, not in the group
	eve      = "sip:eve@" + domain  // in the group, not signed in
)

var loopback = netip.MustParseAddr("127.0.0.1")

// client is one MCPTT client on loopback: a media socket and a floor control socket, and the server's ports for it.
type client struct {
	t            *testing.T
	media, floor *net.UDPConn
	srvMedia     int
	srvFloor     int
}

func newClient(t *testing.T) *client {
	t.Helper()
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	return &client{t: t, media: open(), floor: open()}
}

func port(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

// offer is this client's SDP: the audio formats given ("97 AMR-WB/16000/1"), the floor parameters.
func (c *client) offer(floor string, formats ...string) Offer {
	sdp := fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP", port(c.media))
	var maps string
	for _, f := range formats {
		var pt int
		var name string
		fmt.Sscanf(f, "%d %s", &pt, &name)
		sdp += fmt.Sprintf(" %d", pt)
		maps += fmt.Sprintf("a=rtpmap:%d %s\r\n", pt, name)
	}
	sdp += "\r\n" + maps + fmt.Sprintf("m=application %d udp MCPTT\r\n", port(c.floor))
	if floor != "" {
		sdp += "a=fmtp:MCPTT " + floor + "\r\n"
	}
	o, err := ParseOffer([]byte(sdp))
	if err != nil {
		c.t.Fatal(err)
	}
	return o
}

func (c *client) join(m *Manager, user, dialog string, o Offer) {
	c.t.Helper()
	answer, err := m.Join(JoinRequest{Dialog: dialog, User: user, Info: Info{SessionType: "chat", RequestURI: fireTeam}, Offer: o})
	if err != nil {
		c.t.Fatalf("%s join: %v", user, err)
	}
	a, err := ParseOffer(answer)
	if err != nil {
		c.t.Fatalf("%s answer %q: %v", user, answer, err)
	}
	c.srvMedia, c.srvFloor = a.MediaPort, a.FloorPort
}

func (c *client) sendFloor(m arbiter.Message) {
	c.t.Helper()
	if _, err := c.floor.WriteToUDP(m.Marshal(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.srvFloor}); err != nil {
		c.t.Fatal(err)
	}
}

// expect reads floor messages until one of type want comes (others, such as repeated Floor Idles, are passed over).
func (c *client) expect(want arbiter.Subtype) arbiter.Message {
	c.t.Helper()
	buf := make([]byte, 1500)
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = c.floor.SetReadDeadline(deadline)
		n, err := c.floor.Read(buf)
		if err != nil {
			c.t.Fatalf("no %v: %v", want, err)
		}
		m, err := arbiter.Parse(buf[:n])
		if err != nil {
			c.t.Fatalf("floor packet: %v", err)
		}
		if m.Subtype == want {
			return m
		}
	}
}

func rtp(pt uint8, seq uint16) []byte {
	b := make([]byte, 12, 12+4)
	b[0], b[1] = 0x80, pt
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[8:], 0xA11CE)
	return append(b, "beep"...)
}

func (c *client) sendMedia(pt uint8, seq uint16) {
	c.t.Helper()
	if _, err := c.media.WriteToUDP(rtp(pt, seq), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.srvMedia}); err != nil {
		c.t.Fatal(err)
	}
}

// heard is the next RTP packet that reaches the client within wait (nil if none).
func (c *client) heard(wait time.Duration) []byte {
	buf := make([]byte, 1500)
	_ = c.media.SetReadDeadline(time.Now().Add(wait))
	n, err := c.media.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func newManager(t *testing.T) *Manager {
	t.Helper()
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob, carol, dan, eve}}})
	if err != nil {
		t.Fatal(err)
	}
	users := directory.NewStore()
	for _, u := range []string{alice, bob, carol, dan, dave} {
		users.Register(u, time.Hour)
	}
	pool, err := relay.NewPool(loopback, 42000, 42999)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(Config{Address: loopback, Floor: arbiter.DefaultConfig()}, groups, users, pool)
	t.Cleanup(m.Close)
	return m
}

// Three members talk in turn on a chat group call: the floor, the voice and the PT numbers, end to end over UDP.
func TestAChatGroupCallEndToEnd(t *testing.T) {
	m := newManager(t)
	a, b, c := newClient(t), newClient(t), newClient(t)

	a.join(m, alice, "dialog-a", a.offer("", "97 AMR-WB/16000/1"))
	a.expect(arbiter.FloorIdle) // a newcomer hears the floor's state
	b.join(m, bob, "dialog-b", b.offer("", "96 AMR-WB/16000", "0 PCMU/8000"))
	b.expect(arbiter.FloorIdle)
	c.join(m, carol, "dialog-c", c.offer("mc_queueing", "0 PCMU/8000", "98 AMR-WB/16000/1"))
	c.expect(arbiter.FloorIdle)
	if calls, members := m.Stats(); calls != 1 || members != 3 {
		t.Fatalf("%d calls, %d members", calls, members)
	}

	// alice presses PTT
	a.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	g := a.expect(arbiter.FloorGranted)
	for _, cl := range []*client{b, c} {
		if tk := cl.expect(arbiter.FloorTaken); tk.GrantedParty != alice || *tk.GrantedSSRC != *g.GrantedSSRC {
			t.Fatalf("Floor Taken %+v", tk)
		}
	}

	// her voice reaches bob and carol, each with their own number for AMR-WB
	a.sendMedia(97, 1)
	for _, w := range []struct {
		cl *client
		pt uint8
	}{{b, 96}, {c, 98}} {
		p := w.cl.heard(2 * time.Second)
		if p == nil || p[1]&0x7f != w.pt || binary.BigEndian.Uint16(p[2:]) != 1 || string(p[12:]) != "beep" {
			t.Fatalf("heard % x, want PT %d, seq 1, the payload", p, w.pt)
		}
	}
	if p := a.heard(200 * time.Millisecond); p != nil {
		t.Fatal("alice heard herself")
	}

	// bob talks over her: dropped, and he is told to stop
	b.sendMedia(96, 1)
	if r := b.expect(arbiter.FloorRevoke); *r.RejectCause != arbiter.RevokeNoPermission {
		t.Fatalf("bob revoked with %d", *r.RejectCause)
	}
	if p := c.heard(200 * time.Millisecond); p != nil {
		t.Fatal("carol heard bob without the floor")
	}

	// bob cannot queue (he did not offer mc_queueing); carol can
	b.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	if d := b.expect(arbiter.FloorDeny); *d.RejectCause != arbiter.DenyAnotherHasPermission {
		t.Fatalf("bob denied with %d", *d.RejectCause)
	}
	c.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	if q := c.expect(arbiter.FloorQueuePositionInfo); q.Queue.Position != 1 {
		t.Fatalf("carol queued at %d", q.Queue.Position)
	}

	// alice lets go: the floor goes to carol, and her voice reaches alice and bob
	a.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	c.expect(arbiter.FloorGranted)
	if tk := a.expect(arbiter.FloorTaken); tk.GrantedParty != carol {
		t.Fatalf("alice told %q talks", tk.GrantedParty)
	}
	c.sendMedia(98, 7)
	if p := a.heard(2 * time.Second); p == nil || p[1] != 97 {
		t.Fatalf("alice heard % x", p)
	}

	// bob leaves; the call goes on; the last one out ends it
	if !m.Leave("dialog-b") || m.Leave("dialog-b") {
		t.Fatal("Leave did not report the dialog once")
	}
	if calls, members := m.Stats(); calls != 1 || members != 2 {
		t.Fatalf("after bob: %d calls, %d members", calls, members)
	}
	m.Leave("dialog-a")
	m.Leave("dialog-c")
	if calls, members := m.Stats(); calls != 0 || members != 0 {
		t.Fatalf("after all: %d calls, %d members", calls, members)
	}
}

// Joining with mc_implicit_request asks for the floor too: the first member in gets it as the second joins.
func TestJoiningWithAnImplicitRequest(t *testing.T) {
	m := newManager(t)
	a, b := newClient(t), newClient(t)
	b.join(m, bob, "dialog-b", b.offer("", "0 PCMU/8000"))
	b.expect(arbiter.FloorIdle)
	a.join(m, alice, "dialog-a", a.offer("mc_implicit_request", "0 PCMU/8000"))
	a.expect(arbiter.FloorGranted)
	if tk := b.expect(arbiter.FloorTaken); tk.GrantedParty != alice {
		t.Fatalf("bob told %q talks", tk.GrantedParty)
	}
}

func TestJoinsThatAreRefused(t *testing.T) {
	m := newManager(t)
	a := newClient(t)
	a.join(m, alice, "dialog-a", a.offer("", "97 AMR-WB/16000/1"))

	x := newClient(t)
	for _, c := range []struct {
		name string
		req  JoinRequest
		code int
	}{
		{"not in the group", JoinRequest{User: dave, Info: Info{SessionType: "chat", RequestURI: fireTeam}}, 403},
		{"not signed in", JoinRequest{User: eve, Info: Info{SessionType: "chat", RequestURI: fireTeam}}, 403},
		{"no such group", JoinRequest{User: bob, Info: Info{SessionType: "chat", RequestURI: "sip:medics@" + domain}}, 404},
		{"prearranged", JoinRequest{User: bob, Info: Info{SessionType: "prearranged", RequestURI: fireTeam}}, 501},
		{"no identity", JoinRequest{User: "", Info: Info{SessionType: "chat", RequestURI: fireTeam}}, 403},
		{"another codec", JoinRequest{User: dan, Info: Info{SessionType: "chat", RequestURI: fireTeam}, Offer: x.offer("", "9 G722/8000")}, 488},
		{"no floor control", JoinRequest{User: dan, Info: Info{SessionType: "chat", RequestURI: fireTeam}, Offer: Offer{Formats: []Format{{PT: 0, Name: "PCMU/8000"}}}}, 488},
	} {
		c.req.Dialog = "dialog-x"
		if c.req.Offer.MediaPort == 0 && c.req.Offer.FloorPort == 0 && c.name != "no floor control" {
			c.req.Offer = x.offer("", "97 AMR-WB/16000/1")
		}
		_, err := m.Join(c.req)
		r, ok := IsRefusal(err)
		if !ok || r.Code != c.code {
			t.Errorf("%s: %v, want %d", c.name, err, c.code)
		}
	}
	if _, members := m.Stats(); members != 1 {
		t.Fatalf("%d members after refused joins", members)
	}
}

// A re-INVITE in the same dialog gets the same answer; the same user from a new dialog replaces the old one.
func TestJoiningAgain(t *testing.T) {
	m := newManager(t)
	a := newClient(t)
	o := a.offer("", "0 PCMU/8000")
	req := JoinRequest{Dialog: "dialog-1", User: alice, Info: Info{SessionType: "chat", RequestURI: fireTeam}, Offer: o}
	first, err := m.Join(req)
	if err != nil {
		t.Fatal(err)
	}
	again, err := m.Join(req)
	if err != nil || string(again) != string(first) {
		t.Fatalf("re-INVITE answered %q, %v", again, err)
	}

	req.Dialog = "dialog-2"
	if _, err := m.Join(req); err != nil {
		t.Fatal(err)
	}
	if calls, members := m.Stats(); calls != 1 || members != 1 {
		t.Fatalf("after rejoining: %d calls, %d members", calls, members)
	}
	if m.Leave("dialog-1") {
		t.Fatal("the replaced dialog was still known")
	}
	m.Leave("dialog-2")
	if calls, _ := m.Stats(); calls != 0 {
		t.Fatal("the call did not end")
	}
}

// A second user who INVITEs with a dialog another member holds (a Call-ID collision on the IMS path, or a guess) is
// refused: they never get that member's answer (their media ports), and the member stays in the call.
func TestADialogOfAnotherUserIsRefused(t *testing.T) {
	m := newManager(t)
	a, b := newClient(t), newClient(t)
	first, err := m.Join(JoinRequest{Dialog: "same-call-id", User: alice, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: a.offer("", "0 PCMU/8000")})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := m.Join(JoinRequest{Dialog: "same-call-id", User: bob, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: b.offer("", "0 PCMU/8000")})
	if r, ok := IsRefusal(err); !ok || r.Code != 403 {
		t.Fatalf("bob in alice's dialog: %v, want 403", err)
	}
	if answer != nil {
		t.Fatalf("bob got an answer: %q (alice's is %q)", answer, first)
	}
	if calls, members := m.Stats(); calls != 1 || members != 1 {
		t.Fatalf("after the refused join: %d calls, %d members", calls, members)
	}
	// alice's own re-INVITE still gets her answer
	again, err := m.Join(JoinRequest{Dialog: "same-call-id", User: alice, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: a.offer("", "0 PCMU/8000")})
	if err != nil || string(again) != string(first) {
		t.Fatalf("alice's re-INVITE: %v", err)
	}
	if !m.Leave("same-call-id") {
		t.Fatal("alice's dialog was lost")
	}
}
