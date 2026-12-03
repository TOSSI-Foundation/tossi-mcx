// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"fmt"
	"testing"
	"time"
)

func TestCodeStoreBoundedAndSingleUse(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newCodeStore(3)
	for n := 0; n < 3; n++ {
		if !s.put(now, fmt.Sprint("c", n), grant{expires: now.Add(time.Minute)}) {
			t.Fatalf("put %d refused", n)
		}
	}
	if s.put(now, "c3", grant{expires: now.Add(time.Minute)}) {
		t.Fatal("full table took a code")
	}
	if _, ok := s.take(now, "c0"); !ok {
		t.Fatal("take c0")
	}
	if _, ok := s.take(now, "c0"); ok {
		t.Fatal("c0 taken twice")
	}
	// expired codes are swept to make room, and an expired code is never good
	later := now.Add(time.Minute)
	if !s.put(later, "c4", grant{expires: later.Add(time.Minute)}) || s.len() != 1 {
		t.Fatalf("expired codes not swept: %d left", s.len())
	}
	s.put(now, "old", grant{expires: now.Add(time.Second)})
	if _, ok := s.take(now.Add(time.Second), "old"); ok {
		t.Fatal("expired code taken")
	}
}

func TestLockoutTableBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newLockout(4)
	if ok, _ := l.begin(now, "u\x00a", "i\x00x"); !ok {
		t.Fatal("first")
	}
	if ok, _ := l.begin(now, "u\x00b", "i\x00x"); !ok {
		t.Fatal("second")
	}
	if ok, _ := l.begin(now, "u\x00c", "i\x00y"); ok {
		t.Fatal("full table took new keys (must fail closed)")
	}
	if len(l.m) != 3 {
		t.Fatalf("%d entries, want 3 (nothing reserved on refusal)", len(l.m))
	}
	// idle entries are swept once the window has passed
	later := now.Add(failureWindow + time.Second)
	if ok, _ := l.begin(later, "u\x00c", "i\x00y"); !ok || len(l.m) != 2 {
		t.Fatalf("not swept: %d entries", len(l.m))
	}
	// a success gives the IP its attempt back and forgets the user
	l.succeeded("u\x00c", "i\x00y")
	if _, ok := l.m["u\x00c"]; ok || l.m["i\x00y"].fails != 0 {
		t.Fatal("success not applied")
	}
}

func TestMask(t *testing.T) {
	for in, want := range map[string]string{
		"":               "***",
		"abcd":           "***",
		aliceMCPTT:       "***7488",
		"sip:7@x":        "***",
		"alice":          "***lice",
		"user\x01\x02ab": "***??ab",
	} {
		if got := mask(in); got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
}
