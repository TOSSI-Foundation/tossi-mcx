// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package arbiter

import (
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
)

// TS 24.581 §9.2.5: a Transmission Granted is APP "MCV1" subtype 0; the granted SSRC goes in field 23.
func TestTransmissionGrantedOctets(t *testing.T) {
	m := Message{Dialect: DialectMCVideo, Subtype: FloorGranted, AckRequested: true, SSRC: 0x11223344,
		Duration: U16(30), GrantedSSRC: U32(0xCAFEBABE)}
	// V=2, ack wanted, subtype 0; APP; 24 octets = 6 words - 1; the SSRC; the name
	want := "90cc0005" + "11223344" + hex.EncodeToString([]byte("MCV1")) +
		"0102001e" + // Duration (1): 30 s
		"1706cafebabe0000" // Video SSRC of the Transmitting User (23): 4 octets + 2 spare
	got := hex.EncodeToString(m.Marshal())
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestEveryFloorMessageRoundTripsAsTransmissionControl(t *testing.T) {
	for s, c := range toVideo {
		m := Message{Dialect: DialectMCVideo, Subtype: s, SSRC: 7, UserID: "sip:alice@mcx.example", Sequence: U16(3),
			Indicator: U16(IndicatorNormal), GrantedSSRC: U32(99)}
		b := m.Marshal()
		if string(b[8:12]) != c.name || b[0]&0x0f != c.sub {
			t.Fatalf("%v: header %s/%d, want %s/%d", s, b[8:12], b[0]&0x0f, c.name, c.sub)
		}
		back, err := Parse(b)
		if err != nil || !reflect.DeepEqual(back, m) {
			t.Fatalf("%v: %+v %v", s, back, err)
		}
	}
	// an MCPTT message stays MCPTT, with its SSRC in field 14
	m := Message{Subtype: FloorGranted, SSRC: 1, GrantedSSRC: U32(5)}
	if back, err := Parse(m.Marshal()); err != nil || back.Dialect != DialectMCPTT || *back.GrantedSSRC != 5 {
		t.Fatalf("%+v %v", back, err)
	}
}

func TestATransmissionControlAckNamesItsMessage(t *testing.T) {
	ack := Message{Dialect: DialectMCVideo, Subtype: FloorAck, SSRC: 1, Source: U16(0), AckedType: subtypePtr(FloorGranted)}
	back, err := Parse(ack.Marshal())
	if err != nil || *back.AckedType != FloorGranted {
		t.Fatalf("%+v %v", back, err)
	}
	rel := Message{Dialect: DialectMCVideo, Subtype: FloorAck, SSRC: 1, AckedType: subtypePtr(FloorRelease)}
	if back, err := Parse(rel.Marshal()); err != nil || *back.AckedType != FloorRelease { // MCV0 2, not MCV1 2 (Taken)
		t.Fatalf("%+v %v", back, err)
	}
}

func TestAnUnknownTransmissionControlMessageIsIgnored(t *testing.T) {
	b := (Message{Dialect: DialectMCVideo, Subtype: FloorRequest, SSRC: 1}).Marshal()
	b[0] = b[0]&^0x0f | 7 // MCV0 subtype 7: Remote Transmission request, not served
	if _, err := Parse(b); !errors.Is(err, ErrNotFloor) {
		t.Fatalf("got %v, want ErrNotFloor", err)
	}
}

func subtypePtr(s Subtype) *Subtype { return &s }
