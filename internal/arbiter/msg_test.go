// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package arbiter

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The octets worked out by hand from TS 24.380 §8.2: a Floor Granted that asks for an ack.
func TestMarshalFloorGrantedOctetByOctet(t *testing.T) {
	m := Message{
		Subtype: FloorGranted, AckRequested: true, SSRC: 0xAABBCCDD,
		Priority: U8(5), Duration: U16(30), GrantedSSRC: U32(0x11223344),
	}
	want := unhex(t, ""+
		"91 CC 00 06"+ // V=2, x=1 (ack), subtype 1; PT 204; 7 words - 1
		"AA BB CC DD"+ // SSRC of the server
		"4D 43 50 54"+ // "MCPT"
		"00 02 05 00"+ // Floor Priority: 5, spare
		"01 02 00 1E"+ // Duration: 30 s
		"0E 06 11 22 33 44 00 00") // Audio SSRC of Granted Participant + 2 spare
	if got := m.Marshal(); !bytes.Equal(got, want) {
		t.Fatalf("\n got %X\nwant %X", got, want)
	}
}

func TestTextFieldsArePaddedToFourOctets(t *testing.T) {
	b := Message{Subtype: FloorRelease, UserID: "sip:a@x"}.Marshal() // 2 + 7 octets -> 12
	if len(b) != 12+12 {
		t.Fatalf("%d octets, want 24", len(b))
	}
	if !bytes.Equal(b[12:], []byte{6, 7, 's', 'i', 'p', ':', 'a', '@', 'x', 0, 0, 0}) {
		t.Fatalf("User ID field % X", b[12:])
	}
}

func TestEveryMessageSurvivesARoundTrip(t *testing.T) {
	granted := FloorGranted
	for _, m := range []Message{
		{Subtype: FloorRequest, SSRC: 1, Priority: U8(7), Indicator: U16(IndicatorNormal | IndicatorQueueing)},
		{Subtype: FloorGranted, SSRC: 2, Duration: U16(30), Priority: U8(7), GrantedSSRC: U32(99), QueueSize: U16(2)},
		{Subtype: FloorDeny, AckRequested: true, SSRC: 3, RejectCause: U16(DenyAnotherHasPermission), RejectPhrase: "busy"},
		{Subtype: FloorDeny, SSRC: 3, RejectCause: U16(DenyQueueFull)},
		{Subtype: FloorRelease, AckRequested: true, SSRC: 4, UserID: "sip:alice@mcx"},
		{Subtype: FloorIdle, SSRC: 5, Sequence: U16(65535), Indicator: U16(IndicatorEmergency)},
		{Subtype: FloorTaken, SSRC: 6, GrantedParty: "sip:bob@mcx", PermissionToRequest: Bool(true), Sequence: U16(8), GrantedSSRC: U32(7)},
		{Subtype: FloorTaken, SSRC: 6, GrantedParty: "sip:bob@mcx", PermissionToRequest: Bool(false)},
		{Subtype: FloorRevoke, SSRC: 7, RejectCause: U16(RevokeBurstTooLong)},
		{Subtype: FloorQueuePositionRequest, SSRC: 8},
		{Subtype: FloorQueuePositionInfo, SSRC: 9, Queue: &QueueInfo{Position: 2, Priority: 4}, QueuedUserID: "sip:c@mcx"},
		{Subtype: FloorAck, SSRC: 10, Source: U16(SourceParticipant), AckedType: &granted},
	} {
		got, err := Parse(m.Marshal())
		if err != nil {
			t.Errorf("%v: %v", m.Subtype, err)
			continue
		}
		if !reflect.DeepEqual(got, m) {
			t.Errorf("%v:\n got %+v\nwant %+v", m.Subtype, got, m)
		}
	}
}

// A newer client may send fields this server does not know (here Track Info, 11): they are skipped.
func TestParseSkipsUnknownFields(t *testing.T) {
	b := unhex(t, ""+
		"80 CC 00 05"+ // Floor Request; 6 words - 1
		"00 00 00 2A"+ // SSRC 42
		"4D 43 50 54"+
		"0B 06 01 03 61 62 63 00"+ // Track Info: queueing 1, type "abc" + pad (6 octets, then 2 of padding)
		"00 02 09 00") // Floor Priority 9
	m, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.Subtype != FloorRequest || m.SSRC != 42 || m.Priority == nil || *m.Priority != 9 {
		t.Fatalf("read as %+v", m)
	}
}

func TestParseHonoursRTCPPadding(t *testing.T) {
	b := unhex(t, ""+
		"A5 CC 00 04"+ // P=1, Floor Idle; 5 words - 1
		"00 00 00 01"+
		"4D 43 50 54"+
		"08 02 00 03"+ // Message Sequence Number 3
		"00 00 00 04") // 4 octets of padding, the last says 4
	m, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.Subtype != FloorIdle || m.Sequence == nil || *m.Sequence != 3 {
		t.Fatalf("read as %+v", m)
	}
}

func TestParseRefusesBrokenMessages(t *testing.T) {
	good := Message{Subtype: FloorRelease, UserID: "sip:a@x"}.Marshal()
	for _, c := range []struct {
		name string
		b    []byte
		want string
	}{
		{"shorter than a header", good[:8], "shorter than its 12-octet header"},
		{"RTCP version 1", append([]byte{0x44}, good[1:]...), "RTCP version 1"},
		{"length past the end", good[:20], "says 24 octets, has 20"},
		{"field past the end", unhex(t, "80CC0003 00000001 4D435054 06090000"), "runs past the message"},
		{"Duration of 1 octet", unhex(t, "80CC0003 00000001 4D435054 01010000"), "want at least 2"},
		{"padding longer than the message", unhex(t, "A0CC0003 00000001 4D435054 000000FF"), "padding of 255"},
	} {
		_, err := Parse(c.b)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	other := unhex(t, "80CC0002 00000001 4D434443") // an APP packet named MCDC
	if _, err := Parse(other); !errors.Is(err, ErrNotFloor) {
		t.Errorf("another APP name: %v, want ErrNotFloor", err)
	}
}

// A compound RTCP packet: a receiver report first (RFC 3550 §6.1), then the floor message.
func TestParseAllSkipsOtherRTCPPackets(t *testing.T) {
	rr := unhex(t, "80C90001 00000009") // Receiver Report with no report blocks
	floor := Message{Subtype: FloorRequest, SSRC: 9, Priority: U8(1)}.Marshal()
	got, err := ParseAll(append(rr, floor...))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Subtype != FloorRequest || got[0].SSRC != 9 {
		t.Fatalf("read as %+v", got)
	}
	if _, err := ParseAll(append(rr, floor[:10]...)); err == nil {
		t.Fatal("a cut floor message was accepted")
	}
}

func TestSubtypeNames(t *testing.T) {
	if FloorQueuePositionInfo.String() != "Floor Queue Position Info" || Subtype(14).String() != "subtype 14" {
		t.Fatal(FloorQueuePositionInfo.String(), Subtype(14).String())
	}
}
