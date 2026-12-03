// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

func (e *env) try(user, pass, ip string) int {
	_, challenge := pkcePair(e.t)
	return e.postForm("/idms/authorize", ip, authParams(challenge, user, pass)).Code
}

func TestLockoutPerUsername(t *testing.T) {
	e := newEnv(t)
	for n := 0; n < maxFailures; n++ {
		if got := e.try("alice", "wrong", fmt.Sprintf("192.0.2.%d", n+1)); got != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", n+1, got)
		}
	}
	// locked: even the right password, from a fresh IP, is refused without a password check
	before := kdfRuns.Load()
	_, challenge := pkcePair(t)
	rec := e.postForm("/idms/authorize", "198.51.100.1", authParams(challenge, "alice", alicePass))
	if rec.Code != http.StatusTooManyRequests || oauthError(t, rec) != "temporarily_unavailable" || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("locked: %d %s Retry-After %q", rec.Code, rec.Body, rec.Header().Get("Retry-After"))
	}
	if kdfRuns.Load() != before {
		t.Fatal("password checked while locked")
	}
	// other users are not affected
	if got := e.try("bob", bobPass, "198.51.100.2"); got != http.StatusFound {
		t.Fatalf("bob: %d", got)
	}
	e.clock.Advance(lockoutDuration - time.Second)
	if got := e.try("alice", alicePass, "198.51.100.1"); got != http.StatusTooManyRequests {
		t.Fatalf("59 s later: %d", got)
	}
	e.clock.Advance(time.Second)
	if got := e.try("alice", alicePass, "198.51.100.1"); got != http.StatusFound {
		t.Fatalf("60 s later: %d", got)
	}
}

func TestLockoutPerIP(t *testing.T) {
	e := newEnv(t)
	ip := "203.0.113.7"
	for n := 0; n < maxFailures; n++ { // password spraying: a different username each time
		if got := e.try(fmt.Sprintf("user%d", n), "guess", ip); got != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", n+1, got)
		}
	}
	if got := e.try("alice", alicePass, ip); got != http.StatusTooManyRequests {
		t.Fatalf("same IP after 5 failures: %d", got)
	}
	if got := e.try("alice", alicePass, "203.0.113.8"); got != http.StatusFound {
		t.Fatalf("other IP: %d", got)
	}
	// IPv6: the whole /64 is one key
	for n := 0; n < maxFailures; n++ {
		e.try("nobody", "guess", fmt.Sprintf("[2001:db8:1:2::%x]", n+1))
	}
	if got := e.try("bob", bobPass, "[2001:db8:1:2::ffff]"); got != http.StatusTooManyRequests {
		t.Fatalf("same /64: %d", got)
	}
}

func TestSuccessResetsUsernameCount(t *testing.T) {
	e := newEnv(t)
	for round := 0; round < 3; round++ {
		for n := 0; n < maxFailures-1; n++ {
			if got := e.try("alice", "wrong", fmt.Sprintf("192.0.2.%d", 10*round+n+1)); got != http.StatusUnauthorized {
				t.Fatalf("round %d failure %d: %d", round, n+1, got)
			}
		}
		if got := e.try("alice", alicePass, "198.51.100.9"); got != http.StatusFound {
			t.Fatalf("round %d: good login refused: %d", round, got)
		}
	}
}

func TestFailuresForgottenAfterWindow(t *testing.T) {
	e := newEnv(t)
	for n := 0; n < maxFailures-1; n++ {
		e.try("alice", "wrong", "192.0.2.1")
	}
	e.clock.Advance(failureWindow + time.Second)
	for n := 0; n < maxFailures-1; n++ {
		if got := e.try("alice", "wrong", "192.0.2.1"); got != http.StatusUnauthorized {
			t.Fatalf("after the window, failure %d: %d", n+1, got)
		}
	}
}

// TestParallelGuessesCannotOverrun: 20 guesses at once still get exactly maxFailures password checks.
func TestParallelGuessesCannotOverrun(t *testing.T) {
	e := newEnv(t)
	before := kdfRuns.Load()
	codes := make(chan int, 20)
	var wg sync.WaitGroup
	for n := 0; n < 20; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- e.try("alice", "wrong", fmt.Sprintf("192.0.2.%d", n+1))
		}()
	}
	wg.Wait()
	close(codes)
	count := map[int]int{}
	for c := range codes {
		count[c]++
	}
	if count[http.StatusUnauthorized] != maxFailures || count[http.StatusTooManyRequests] != 20-maxFailures {
		t.Fatalf("answers %v", count)
	}
	if runs := kdfRuns.Load() - before; runs != maxFailures {
		t.Fatalf("%d password checks, want %d", runs, maxFailures)
	}
}

// TestNoUserEnumeration: an unknown username and a wrong password get byte-identical answers, both pay for one
// password check, and both lock out the same way.
func TestNoUserEnumeration(t *testing.T) {
	e := newEnv(t)
	_, challenge := pkcePair(t)
	answer := func(user, ip string) (int, string, http.Header, uint64) {
		before := kdfRuns.Load()
		rec := e.postForm("/idms/authorize", ip, authParams(challenge, user, "wrong-password"))
		return rec.Code, rec.Body.String(), rec.Header(), kdfRuns.Load() - before
	}
	c1, b1, h1, k1 := answer("alice", "192.0.2.1")
	c2, b2, h2, k2 := answer("no-such-user", "192.0.2.2")
	if c1 != c2 || b1 != b2 || fmt.Sprint(h1) != fmt.Sprint(h2) {
		t.Fatalf("answers differ:\n%d %s %v\n%d %s %v", c1, b1, h1, c2, b2, h2)
	}
	if k1 != 1 || k2 != 1 {
		t.Fatalf("password checks: known %d, unknown %d; want 1 each", k1, k2)
	}
	if e.idms.users.Load().dummyHash == "" || CheckPassword(e.idms.users.Load().dummyHash, "") {
		t.Fatal("dummy hash missing or trivially matching")
	}
	if iter, _, _, _ := parseHash(e.idms.users.Load().dummyHash); iter != testIter {
		t.Fatalf("dummy hash has %d iterations, want the users' %d", iter, testIter)
	}
	for _, user := range []string{"alice", "no-such-user"} {
		for n := 0; n < maxFailures; n++ {
			answer(user, fmt.Sprintf("198.51.%d.%d", len(user), n+1))
		}
		if c, _, _, _ := answer(user, "203.0.113.99"); c != http.StatusTooManyRequests {
			t.Fatalf("%s not locked: %d", user, c)
		}
	}
}
