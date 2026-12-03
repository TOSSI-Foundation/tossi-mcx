// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestGroupsAreReplacedWholeAndABadListIsRefused(t *testing.T) {
	g, err := NewGroups([]Group{{ID: "sip:a@x", Name: "A", Members: []string{"sip:1@x"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Replace([]Group{{ID: "sip:a@x", Members: []string{"sip:1@x", "sip:2@x"}}, {ID: "sip:b@x", Members: []string{"sip:2@x"}}}); err != nil {
		t.Fatal(err)
	}
	if !g.IsMember("sip:a@x", "sip:2@x") || g.Count() != 2 || len(g.Of("sip:2@x")) != 2 || len(g.Of("sip:1@x")) != 1 {
		t.Fatalf("after Replace: count %d, groups of 2: %v", g.Count(), g.Of("sip:2@x"))
	}
	if err := g.Replace([]Group{{ID: "sip:c@x"}}); err == nil { // a group without members
		t.Fatal("a bad list was accepted")
	}
	if g.Count() != 2 {
		t.Fatal("a refused list changed the groups")
	}
}

// Readers never see a half-replaced list (run with -race).
func TestGroupsReplaceIsSafeWhileRead(t *testing.T) {
	g, _ := NewGroups([]Group{{ID: "sip:a@x", Members: []string{"sip:1@x"}}})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 2000; n++ {
				g.IsMember("sip:a@x", "sip:1@x")
				g.Of("sip:1@x")
			}
		}()
	}
	for n := 0; n < 200; n++ {
		_ = g.Replace([]Group{{ID: "sip:a@x", Members: []string{"sip:1@x"}}, {ID: "sip:b@x", Members: []string{"sip:1@x"}}})
	}
	wg.Wait()
}

func TestTheGroupsFileRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.yaml")
	in := []Group{{ID: "sip:fire@x", Name: "Fire", Members: []string{"sip:1@x", "sip:2@x"}}}
	if err := SaveGroupsFile(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := LoadGroupsFile(path)
	if err != nil || len(out) != 1 || out[0].Name != "Fire" || len(out[0].Members) != 2 {
		t.Fatalf("read back %v %v", out, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o", st.Mode().Perm())
	}
	if err := os.WriteFile(path, []byte("groups: [{id: sip:x@y}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGroupsFile(path); err == nil {
		t.Fatal("a group without members was read")
	}
}

func TestAffiliationsReplaceAndExpire(t *testing.T) {
	a := NewAffiliations()
	now := time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return now }
	if _, known := a.Listens("sip:1@x", "sip:fire@x"); known {
		t.Fatal("a user who never said is known")
	}
	a.Set("sip:1@x", []string{"sip:fire@x"}, time.Minute)
	if l, k := a.Listens("sip:1@x", "sip:fire@x"); !l || !k {
		t.Fatal("not listening to the group they listed")
	}
	if l, k := a.Listens("sip:1@x", "sip:police@x"); l || !k {
		t.Fatal("listening to a group they did not list")
	}
	a.Set("sip:1@x", nil, time.Minute) // the complete list is now: none
	if l, _ := a.Listens("sip:1@x", "sip:fire@x"); l {
		t.Fatal("an empty list kept the old group")
	}
	now = now.Add(2 * time.Minute)
	if _, known := a.Listens("sip:1@x", "sip:fire@x"); known {
		t.Fatal("an expired list is still in force")
	}
}
