// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"strings"
	"testing"
)

const (
	fireTeam = "sip:fire-team@ims.mnc001.mcc001.3gppnetwork.org"
	bob      = "sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org"
	carol    = "sip:001010100007489@ims.mnc001.mcc001.3gppnetwork.org"
)

func TestParseIdentityGivesOneSpellingForEach(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{alice, alice},
		{"  <" + alice + ">  ", alice},
		{"SIP:001010100007487@IMS.mnc001.MCC001.3gppnetwork.org", alice},
		{"sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org:5060;transport=udp", alice},
		{"sips:Dispatch@mcx.example", "sips:Dispatch@mcx.example"}, // the user part keeps its case
		{"sip:alice@[2001:db8::1]:5060", "sip:alice@2001:db8::1"},
	} {
		got, err := ParseIdentity(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseIdentity(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "alice@x", "tel:+4930123", "sip:x", "sip:@x", "sip:a@", "sip:a b@x"} {
		if got, err := ParseIdentity(bad); err == nil {
			t.Errorf("ParseIdentity(%q) = %q, want an error", bad, got)
		}
	}
}

func TestGroupsAnswerMembershipInAnySpelling(t *testing.T) {
	g, err := NewGroups([]Group{
		{ID: fireTeam, Name: "Fire team", Members: []string{alice, "<" + strings.ToUpper(bob[:4]) + bob[4:] + ">"}},
		{ID: "sip:medics@ims.mnc001.mcc001.3gppnetwork.org", Members: []string{carol}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if g.Count() != 2 {
		t.Fatalf("%d groups", g.Count())
	}
	if !g.IsMember(fireTeam, bob) || !g.IsMember("sip:fire-team@IMS.mnc001.mcc001.3gppnetwork.org:5070", alice) {
		t.Fatal("a member was not found")
	}
	if g.IsMember(fireTeam, carol) || g.IsMember("sip:nobody@x", alice) || g.IsMember("garbage", alice) {
		t.Fatal("a non-member was found")
	}

	gr, ok := g.Lookup(fireTeam)
	if !ok || gr.Name != "Fire team" || len(gr.Members) != 2 || gr.Members[1] != bob {
		t.Fatalf("Lookup = %+v, %v", gr, ok)
	}
	gr.Members[0] = "sip:intruder@x" // changing the copy must not change the group
	if again, _ := g.Lookup(fireTeam); again.Members[0] != alice {
		t.Fatal("Lookup handed out the shared member list")
	}
}

func TestNewGroupsReportsEveryProblem(t *testing.T) {
	_, err := NewGroups([]Group{
		{ID: "fire-team", Members: []string{alice}},
		{ID: fireTeam, Members: []string{alice, "bob", alice}},
		{ID: "SIP:fire-team@IMS.MNC001.mcc001.3gppnetwork.org", Members: []string{bob}}, // only the case of scheme and host differs
		{ID: "sip:empty@x"},
	})
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{
		`group 0 (fire-team): id: "fire-team" is not a sip: or sips: URI`,
		`group 1 (` + fireTeam + `): member "bob"`,
		`group 1 (` + fireTeam + `): member ` + alice + ` listed twice`,
		`group 2 (SIP:fire-team@IMS.MNC001.mcc001.3gppnetwork.org): listed twice`,
		`group 3 (sip:empty@x): no members`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from:\n%v", want, err)
		}
	}
}
