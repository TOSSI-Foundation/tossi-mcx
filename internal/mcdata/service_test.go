// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
)

const (
	alice    = "sip:alice@mcx.example"
	bob      = "sip:bob@mcx.example"
	carol    = "sip:carol@mcx.example"
	dave     = "sip:dave@mcx.example" // an account, in no group
	fireTeam = "sip:fire-team@mcx.example"
)

// clock is a test's time: it moves only when told.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// courier is a test's client edge: who is online, what each delivery gets back, and what was delivered.
type courier struct {
	mu     sync.Mutex
	online map[string]bool
	answer func(*Item) error // nil: every delivery is taken
	got    chan *Item
}

func newCourier(online ...string) *courier {
	c := &courier{online: map[string]bool{}, got: make(chan *Item, 64)}
	for _, u := range online {
		c.online[u] = true
	}
	return c
}

func (c *courier) setOnline(u string, on bool) { c.mu.Lock(); c.online[u] = on; c.mu.Unlock() }

func (c *courier) setAnswer(f func(*Item) error) { c.mu.Lock(); c.answer = f; c.mu.Unlock() }

func (c *courier) Reachable(u string) bool { c.mu.Lock(); defer c.mu.Unlock(); return c.online[u] }

func (c *courier) Deliver(_ context.Context, it *Item) error {
	c.mu.Lock()
	a := c.answer
	c.mu.Unlock()
	if a != nil {
		if err := a(it); err != nil {
			return err
		}
	}
	c.got <- it
	return nil
}

func (c *courier) next(t *testing.T) *Item {
	t.Helper()
	select {
	case it := <-c.got:
		return it
	case <-time.After(3 * time.Second):
		t.Fatal("nothing delivered")
		return nil
	}
}

func (c *courier) none(t *testing.T) {
	t.Helper()
	select {
	case it := <-c.got:
		t.Fatalf("delivered %s to %s, want nothing", it.Kind, it.To)
	case <-time.After(100 * time.Millisecond):
	}
}

func newTestService(t *testing.T, c *courier, clk *clock, files *Files) *Service {
	t.Helper()
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob, carol}}})
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{alice: true, bob: true, carol: true, dave: true}
	s := newService(Config{Groups: groups, KnownUser: func(u string) bool { return known[u] }, Files: files,
		MaxSDSBytes: 100, Outbox: OutboxConfig{PerUser: 3, Retry: time.Minute, TTL: time.Hour}}, c, clk.now, 0)
	t.Cleanup(s.Close)
	return s
}

func sds(id ID, disposition byte, text string) (sig, payload []byte) {
	sig = (&Signalling{Type: TypeSDSSignalling, Time: 1, Conversation: conv, Message: id, Disposition: disposition}).Marshal()
	payload = (&DataPayload{Payloads: []Payload{{ContentText, []byte(text)}}}).Marshal()
	return sig, payload
}

func groupSDS(from string, id ID, text string) Request {
	sig, p := sds(id, WantDelivery, text)
	return Request{From: from, Info: Info{RequestType: GroupSDS, RequestURI: fireTeam}, Signalling: sig, Payload: p}
}

func oneSDS(from, to string, id ID, text string) Request {
	sig, p := sds(id, WantDelivery, text)
	return Request{From: from, Info: Info{RequestType: OneToOneSDS}, Targets: []string{to}, Signalling: sig, Payload: p}
}

func TestAGroupMessageGoesToTheOtherMembers(t *testing.T) {
	c := newCourier(bob, carol)
	s := newTestService(t, c, &clock{t: time.Unix(1000, 0)}, nil)
	r := s.Submit(groupSDS(alice, msg1, "on scene"))
	if r.Code != 200 || r.Queued != 2 {
		t.Fatalf("%+v", r)
	}
	got := map[string]*Item{}
	for range 2 {
		it := c.next(t)
		got[it.To] = it
	}
	b := got[bob]
	if b == nil || got[carol] == nil || got[alice] != nil {
		t.Fatalf("delivered to %v", got)
	}
	if b.Bodies.Info != (Info{RequestType: GroupSDS, RequestURI: bob, CallingUser: alice, CallingGroup: fireTeam}) {
		t.Fatalf("info %+v", b.Bodies.Info)
	}
	if dp, err := ParseDataPayload(b.Bodies.Payload); err != nil || string(dp.Payloads[0].Data) != "on scene" {
		t.Fatalf("payload %v", err)
	}
}

func TestWhoMaySendWhat(t *testing.T) {
	s := newTestService(t, newCourier(), &clock{t: time.Unix(1000, 0)}, nil)
	sig, p := sds(NewID(), 0, "x")
	spoofed := (&Signalling{Type: TypeSDSSignalling, Conversation: conv, Message: NewID(), Sender: bob}).Marshal()
	for name, tc := range map[string]struct {
		r    Request
		code int
	}{
		"not a member":       {groupSDS(dave, NewID(), "x"), http.StatusForbidden},
		"no such group":      {Request{From: alice, Info: Info{RequestType: GroupSDS, RequestURI: "sip:nope@mcx.example"}, Signalling: sig, Payload: p}, http.StatusNotFound},
		"no such user":       {oneSDS(alice, "sip:eve@mcx.example", NewID(), "x"), http.StatusNotFound},
		"to yourself":        {oneSDS(alice, alice, NewID(), "x"), http.StatusBadRequest},
		"two targets":        {Request{From: alice, Info: Info{RequestType: OneToOneSDS}, Targets: []string{bob, carol}, Signalling: sig, Payload: p}, http.StatusBadRequest},
		"spoofed sender":     {Request{From: alice, Info: Info{RequestType: OneToOneSDS}, Targets: []string{bob}, Signalling: spoofed, Payload: p}, http.StatusForbidden},
		"too large":          {oneSDS(alice, bob, NewID(), string(make([]byte, 101))), http.StatusRequestEntityTooLarge},
		"type mismatch":      {Request{From: alice, Info: Info{RequestType: OneToOneFD}, Targets: []string{bob}, Signalling: sig, Payload: p}, http.StatusBadRequest},
		"no payload":         {Request{From: alice, Info: Info{RequestType: OneToOneSDS}, Targets: []string{bob}, Signalling: sig}, http.StatusBadRequest},
		"no signalling":      {Request{From: alice, Info: Info{RequestType: OneToOneSDS}, Targets: []string{bob}}, http.StatusBadRequest},
		"FD without service": {fdRequest(alice, bob, "https://x/mcdata/files/0123456789abcdef0123456789abcdef"), http.StatusNotImplemented},
	} {
		if got := s.Submit(tc.r); got.Code != tc.code {
			t.Errorf("%s: %d %q, want %d", name, got.Code, got.Reason, tc.code)
		}
	}
}

func fdRequest(from, to, url string) Request {
	sig := (&Signalling{Type: TypeFDSignalling, Conversation: conv, Message: NewID(), Disposition: WantDownloadComplete,
		File: &Payload{Type: ContentFileURL, Data: []byte(url)}}).Marshal()
	return Request{From: from, Info: Info{RequestType: OneToOneFD}, Targets: []string{to}, Signalling: sig}
}

func TestAMessageSentAgainGoesOnce(t *testing.T) {
	c := newCourier(bob)
	s := newTestService(t, c, &clock{t: time.Unix(1000, 0)}, nil)
	for range 2 {
		if r := s.Submit(oneSDS(alice, bob, msg1, "x")); r.Code != 200 {
			t.Fatalf("%+v", r)
		}
	}
	c.next(t)
	c.none(t)
}

func TestAMessageWaitsForASignedOutUserInOrder(t *testing.T) {
	c := newCourier()
	clk := &clock{t: time.Unix(1000, 0)}
	s := newTestService(t, c, clk, nil)
	a, b := NewID(), NewID()
	s.Submit(oneSDS(alice, bob, a, "first"))
	s.Submit(oneSDS(alice, bob, b, "second"))
	c.none(t)
	if n := s.box.Waiting(bob); n != 2 {
		t.Fatalf("waiting %d", n)
	}
	c.setOnline(bob, true)
	s.Wake(bob) // bob registered
	if first, second := c.next(t), c.next(t); first.Message != a || second.Message != b {
		t.Fatal("not in the order sent")
	}
}

func TestAFailedDeliveryIsTriedAgainAndARefusalDropped(t *testing.T) {
	c := newCourier(bob)
	clk := &clock{t: time.Unix(1000, 0)}
	s := newTestService(t, c, clk, nil)
	var mu sync.Mutex
	fail := errors.New("no answer")
	c.setAnswer(func(*Item) error { mu.Lock(); defer mu.Unlock(); return fail })
	s.Submit(oneSDS(alice, bob, msg1, "x"))
	eventually(t, func() bool { return s.box.Waiting(bob) == 1 && !s.box.busy(bob) })
	mu.Lock()
	fail = nil
	mu.Unlock()
	s.box.sweep() // the retry time has not come
	c.none(t)
	clk.add(2 * time.Minute)
	s.box.sweep()
	if it := c.next(t); it.Message != msg1 {
		t.Fatal("another item")
	}

	// a refusal: dropped, and the sender (who asked for delivery) is told it was not delivered
	c.setAnswer(func(it *Item) error {
		if it.To == bob {
			return ErrRefused
		}
		return nil
	})
	c.setOnline(alice, true)
	other := NewID()
	s.Submit(oneSDS(alice, bob, other, "y"))
	n := c.next(t)
	note, err := ParseNotification(n.Bodies.Signalling)
	if err != nil || n.To != alice || n.Kind != KindNotification || note.Disposition != Undelivered || note.Message != other ||
		note.Sender != bob || n.Bodies.Info.CallingUser != bob {
		t.Fatalf("notice %+v %+v %v", n, note, err)
	}
}

func TestAnExpiredMessageIsReportedUndelivered(t *testing.T) {
	c := newCourier(alice)
	clk := &clock{t: time.Unix(1000, 0)}
	s := newTestService(t, c, clk, nil)
	s.Submit(oneSDS(alice, bob, msg1, "x")) // bob is signed out
	clk.add(2 * time.Hour)
	s.box.sweep()
	n := c.next(t)
	if note, err := ParseNotification(n.Bodies.Signalling); err != nil || n.To != alice || note.Disposition != Undelivered {
		t.Fatalf("%+v %v", n, err)
	}
	if s.box.Waiting(bob) != 0 {
		t.Fatal("still waiting")
	}
}

func TestQueueBounds(t *testing.T) {
	s := newTestService(t, newCourier(), &clock{t: time.Unix(1000, 0)}, nil)
	for i := range 3 {
		if r := s.Submit(oneSDS(alice, bob, NewID(), "x")); r.Code != 200 {
			t.Fatalf("%d: %+v", i, r)
		}
	}
	if r := s.Submit(oneSDS(alice, bob, NewID(), "x")); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("a fourth for one user: %+v", r)
	}
}

func TestNotificationsComeOnlyFromRecipientsAndOnce(t *testing.T) {
	c := newCourier(alice, bob, carol)
	s := newTestService(t, c, &clock{t: time.Unix(1000, 0)}, nil)
	s.Submit(oneSDS(alice, bob, msg1, "x"))
	c.next(t)
	note := func(from string, d byte) Request {
		n := (&Notification{Type: TypeSDSNotification, Disposition: d, Conversation: conv, Message: msg1}).Marshal()
		return Request{From: from, Info: Info{RequestType: OneToOneSDS}, Targets: []string{alice}, Signalling: n}
	}
	if r := s.Submit(note(carol, Read)); r.Code != http.StatusNotFound {
		t.Fatalf("carol never got it: %+v", r)
	}
	if r := s.Submit(note(bob, Delivered)); r.Code != 200 {
		t.Fatalf("%+v", r)
	}
	n := c.next(t)
	if n.To != alice || n.Kind != KindNotification || n.Bodies.Info.CallingUser != bob {
		t.Fatalf("%+v", n)
	}
	s.Submit(note(bob, Delivered)) // the same notification again: not relayed twice
	c.none(t)
	s.Submit(note(bob, Read))
	c.next(t)
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition never met")
}
