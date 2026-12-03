// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

const alice = "sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org"

// a store whose clock the test moves
func clockedStore(start time.Time) (*Store, *time.Time) {
	clock := start
	s := NewStore()
	s.now = func() time.Time { return clock }
	return s, &clock
}

func at(hhmm string) time.Time {
	t, _ := time.Parse("2006-01-02 15:04", "2026-11-10 "+hhmm)
	return t
}

// One morning: signs in at 10:00 for an hour, renewed at 10:30, the sign-in ends at 11:30, signs in again at 12:00.
func TestRegisterRenewalKeepsTheFirstSignInAndAnEndedOneStartsAfresh(t *testing.T) {
	s, clock := clockedStore(at("10:00"))

	if renewed := s.Register(alice, time.Hour); renewed {
		t.Fatal("10:00: a first sign-in reported as a renewal")
	}
	*clock = at("10:30")
	if renewed := s.Register(alice, time.Hour); !renewed {
		t.Fatal("10:30: a renewal reported as a new sign-in")
	}
	r, ok := s.Lookup(alice)
	if !ok || !r.SignedInAt.Equal(at("10:00")) || !r.ExpiresAt.Equal(at("11:30")) {
		t.Fatalf("10:30: %+v, %v; want signed in 10:00, ends 11:30", r, ok)
	}

	*clock = at("11:31")
	if s.IsSignedIn(alice) {
		t.Fatal("11:31: still signed in after the sign-in ended")
	}
	*clock = at("12:00")
	if renewed := s.Register(alice, time.Hour); renewed {
		t.Fatal("12:00: a sign-in after an ended one reported as a renewal")
	}
	if r, _ := s.Lookup(alice); !r.SignedInAt.Equal(at("12:00")) {
		t.Fatalf("12:00: signed in at %v, want 12:00 (a fresh sign-in)", r.SignedInAt)
	}
}

func TestDeregister(t *testing.T) {
	s, clock := clockedStore(at("10:00"))
	if s.Deregister(alice) {
		t.Fatal("signing out someone never signed in reported as signed in")
	}
	s.Register(alice, time.Hour)
	if !s.Deregister(alice) || s.IsSignedIn(alice) {
		t.Fatal("sign-out did not end the sign-in")
	}
	s.Register(alice, time.Hour)
	*clock = at("11:30")
	if s.Deregister(alice) {
		t.Fatal("signing out after the sign-in ended reported as signed in")
	}
}

func TestCountAndSweepLeaveOnlyCurrentSignIns(t *testing.T) {
	s, clock := clockedStore(at("10:00"))
	s.Register("sip:a@x", 10*time.Minute)
	s.Register("sip:b@x", time.Hour)
	s.Register("sip:c@x", time.Hour)
	*clock = at("10:30") // a ended at 10:10
	if n := s.Count(); n != 2 {
		t.Fatalf("Count = %d, want 2", n)
	}
	if n := s.Sweep(); n != 1 {
		t.Fatalf("Sweep removed %d, want 1", n)
	}
	if n := s.Sweep(); n != 0 {
		t.Fatalf("a second Sweep removed %d, want 0", n)
	}
	if !s.IsSignedIn("sip:b@x") || !s.IsSignedIn("sip:c@x") {
		t.Fatal("Sweep removed a current sign-in")
	}
}

func TestRunSweeperSweepsUntilStopped(t *testing.T) {
	s, clock := clockedStore(at("10:00"))
	s.Register(alice, time.Minute)
	*clock = at("10:05")
	ctx, cancel := context.WithCancel(context.Background())
	swept := make(chan int, 1)
	done := make(chan struct{})
	go func() { s.RunSweeper(ctx, 5*time.Millisecond, func(n int) { swept <- n }); close(done) }()
	select {
	case n := <-swept:
		if n != 1 {
			t.Fatalf("swept %d, want 1", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the sweeper never swept")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the sweeper did not stop when its context ended")
	}
}

// Many goroutines signing in, renewing, looking up and signing out at once, as sipgo's handlers do. Run with -race:
// any access outside the lock is reported (and an unlocked Go map would crash with "concurrent map writes").
func TestStoreIsSafeForManyGoroutinesAtOnce(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup
	for g := 0; g < 50; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			id := fmt.Sprintf("sip:%d@x", g%10)
			for i := 0; i < 200; i++ {
				s.Register(id, time.Hour)
				s.IsSignedIn(id)
				s.Count()
				if i%50 == 0 {
					s.Deregister(id)
					s.Sweep()
				}
			}
		}(g)
	}
	wg.Wait()
	if n := s.Count(); n < 1 || n > 10 {
		t.Fatalf("Count = %d after the run, want 1..10", n)
	}
}

// The same user signed in from the IMS and from the TossiCore MCX app: signing out of one leaves the other, the user
// counts once, the first sign-in time stays, and the sign-in ends only when both have.
func TestSignInsFromTwoSourcesAreIndependent(t *testing.T) {
	s, clock := clockedStore(at("10:00"))
	if s.RegisterFrom(FromIMS, alice, time.Hour) {
		t.Fatal("first IMS sign-in reported as a renewal")
	}
	*clock = at("10:10")
	if s.RegisterFrom(FromClient, alice, 2*time.Hour) {
		t.Fatal("first client sign-in reported as a renewal (the IMS one is another source's)")
	}
	if !s.SignedInFrom(FromIMS, alice) || !s.SignedInFrom(FromClient, alice) || s.Count() != 1 {
		t.Fatalf("both sources: ims %v client %v count %d", s.SignedInFrom(FromIMS, alice), s.SignedInFrom(FromClient, alice), s.Count())
	}
	r, ok := s.Lookup(alice)
	if !ok || !r.SignedInAt.Equal(at("10:00")) || !r.ExpiresAt.Equal(at("12:10")) {
		t.Fatalf("Lookup %+v %v; want signed in 10:00, ends 12:10 (the later source)", r, ok)
	}

	// the app signs out: the IMS sign-in stays
	if !s.DeregisterFrom(FromClient, alice) {
		t.Fatal("client sign-out: was not signed in from the client")
	}
	if !s.IsSignedIn(alice) || !s.SignedInFrom(FromIMS, alice) || s.SignedInFrom(FromClient, alice) {
		t.Fatal("the client sign-out ended the IMS sign-in")
	}
	if r, _ := s.Lookup(alice); !r.ExpiresAt.Equal(at("11:00")) {
		t.Fatalf("after the client sign-out the sign-in ends %v, want 11:00", r.ExpiresAt)
	}

	// the IMS signs out (Deregister is the IMS's): nothing left
	s.RegisterFrom(FromClient, alice, time.Hour)
	if !s.Deregister(alice) || !s.IsSignedIn(alice) {
		t.Fatal("the IMS sign-out ended the client sign-in")
	}
	if !s.DeregisterFrom(FromClient, alice) || s.IsSignedIn(alice) || s.Count() != 0 {
		t.Fatal("still signed in after both sources signed out")
	}
	if s.DeregisterFrom(FromClient, alice) || s.DeregisterFrom(Source(99), alice) || s.RegisterFrom(Source(99), alice, time.Hour) {
		t.Fatal("a sign-out of nothing, or an unknown source, reported success")
	}
	if s.IsSignedIn(alice) {
		t.Fatal("an unknown source signed the user in")
	}

	// one source ends by time, the other goes on; the sweeper keeps the user until both ended
	*clock = at("13:00")
	s.RegisterFrom(FromIMS, alice, 10*time.Minute)
	s.RegisterFrom(FromClient, alice, time.Hour)
	*clock = at("13:20")
	if s.Sweep() != 0 || !s.IsSignedIn(alice) || s.SignedInFrom(FromIMS, alice) {
		t.Fatal("13:20: the client sign-in should be the only one left")
	}
	*clock = at("14:01")
	if s.Sweep() != 1 || s.IsSignedIn(alice) {
		t.Fatal("14:01: both sign-ins ended, the user should be swept")
	}
}
