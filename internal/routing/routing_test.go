// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package routing

import "testing"

func TestServiceFor(t *testing.T) {
	tab := NewTable("ims.mnc001.mcc001.3gppnetwork.org", "mcptt", "mcdata", "mcvideo")
	for _, c := range []struct {
		uri  string
		want Service
		ok   bool
	}{
		{"sip:mcptt@ims.mnc001.mcc001.3gppnetwork.org", MCPTT, true},
		{"sip:mcdata@ims.mnc001.mcc001.3gppnetwork.org", MCData, true},
		{"sip:mcvideo@ims.mnc001.mcc001.3gppnetwork.org", MCVideo, true},
		{"sips:mcptt@ims.mnc001.mcc001.3gppnetwork.org", MCPTT, true},
		{"sip:MCPTT@IMS.MNC001.mcc001.3gppnetwork.org", MCPTT, true},
		{"sip:mcvideo@ims.mnc001.mcc001.3gppnetwork.org:5070", MCVideo, true},
		{"sip:mcdata@ims.mnc001.mcc001.3gppnetwork.org;transport=tcp", MCData, true},
		{"sip:mcptt@ims.mnc001.mcc001.3gppnetwork.org:5070;transport=udp;lr", MCPTT, true},
		{"sip:alice@ims.mnc001.mcc001.3gppnetwork.org", "", false},
		{"sip:mcptt@other.example.org", "", false},
		{"sip:ims.mnc001.mcc001.3gppnetwork.org", "", false},
		{"tel:+919876543210", "", false},
		{"mcptt@ims.mnc001.mcc001.3gppnetwork.org", "", false},
		{"", "", false},
	} {
		got, ok := tab.ServiceFor(c.uri)
		if got != c.want || ok != c.ok {
			t.Errorf("ServiceFor(%q) = %q, %v; want %q, %v", c.uri, got, ok, c.want, c.ok)
		}
	}
}
