// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package arbiter decides who may talk: the floor control server of TS 24.380 (MCPTT) — its messages (this file) and
// its state machine (floor.go).
package arbiter

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// A floor control message is an RTCP APP packet (RFC 3550 §6.7, TS 24.380 §8.1.2, §8.2) named "MCPT":
//
//	|V=2|P| Subtype |   PT=APP=204  |            length             |
//	|                             SSRC                              |
//	|                           name=MCPT                           |
//	|                 fields: ID (8) | length (8) | value | padding |
//
// length counts 32-bit words minus one; every field is padded to a 32-bit boundary; the order of the fields does not
// matter (TS 24.380 §8.2.4 ff).

// Subtype is the message type (TS 24.380 table 8.2.2.1-1), without the acknowledgement bit.
type Subtype uint8

const (
	FloorRequest              Subtype = 0
	FloorGranted              Subtype = 1
	FloorTaken                Subtype = 2
	FloorDeny                 Subtype = 3
	FloorRelease              Subtype = 4
	FloorIdle                 Subtype = 5
	FloorRevoke               Subtype = 6
	FloorQueuePositionRequest Subtype = 8
	FloorQueuePositionInfo    Subtype = 9
	FloorAck                  Subtype = 10
)

func (s Subtype) String() string {
	switch s {
	case FloorRequest:
		return "Floor Request"
	case FloorGranted:
		return "Floor Granted"
	case FloorTaken:
		return "Floor Taken"
	case FloorDeny:
		return "Floor Deny"
	case FloorRelease:
		return "Floor Release"
	case FloorIdle:
		return "Floor Idle"
	case FloorRevoke:
		return "Floor Revoke"
	case FloorQueuePositionRequest:
		return "Floor Queue Position Request"
	case FloorQueuePositionInfo:
		return "Floor Queue Position Info"
	case FloorAck:
		return "Floor Ack"
	}
	return fmt.Sprintf("subtype %d", uint8(s))
}

const (
	ackBit = 0x10 // the first subtype bit ("x" in table 8.2.2.1-1): the sender asks for a Floor Ack
	padBit = 0x20 // the RTCP P bit
)

// Field IDs (TS 24.380 table 8.2.3.1-2).
const (
	fieldFloorPriority       = 0
	fieldDuration            = 1
	fieldRejectCause         = 2
	fieldQueueInfo           = 3
	fieldGrantedParty        = 4
	fieldPermissionToRequest = 5
	fieldUserID              = 6
	fieldQueueSize           = 7
	fieldSequence            = 8
	fieldQueuedUserID        = 9
	fieldSource              = 10
	fieldMessageType         = 12
	fieldFloorIndicator      = 13
	fieldGrantedSSRC         = 14
	fieldMessageName         = 16 // MCVideo (TS 24.581 §9.2.3.18)
	fieldVideoSSRC           = 23 // MCVideo: Video SSRC of the Transmitting User (§9.2.3.23)
)

// Floor Indicator bits (TS 24.380 table 8.2.3.15-2; A is the most significant bit).
const (
	IndicatorNormal        uint16 = 0x8000 // A: normal call
	IndicatorBroadcast     uint16 = 0x4000 // B: broadcast group call
	IndicatorSystem        uint16 = 0x2000 // C: system call
	IndicatorEmergency     uint16 = 0x1000 // D: emergency call
	IndicatorImminentPeril uint16 = 0x0800 // E: imminent peril call
	IndicatorQueueing      uint16 = 0x0400 // F: queueing supported
)

// Reject causes of Floor Deny (TS 24.380 §8.2.6) and of Floor Revoke (§8.2.10): the same field, two lists.
const (
	DenyAnotherHasPermission uint16 = 1   // another MCPTT client has permission
	DenyInternalError        uint16 = 2   // internal floor control server error
	DenyOnlyOneParticipant   uint16 = 3   // only one participant
	DenyReceiveOnly          uint16 = 5   // the participant may only listen
	DenyNoResources          uint16 = 6   // no resources available
	DenyQueueFull            uint16 = 7   // queue full
	RevokeOnlyOneClient      uint16 = 1   // only one MCPTT client
	RevokeBurstTooLong       uint16 = 2   // media burst too long
	RevokePreempted          uint16 = 4   // media burst pre-empted
	CauseOther               uint16 = 255 // other reason
)

// Source values: who sent a Floor Ack (TS 24.380 §8.2.3.12).
const (
	SourceParticipant uint16 = 0 // the floor participant
	SourceControlling uint16 = 2 // the controlling MCPTT function: TossiCore MCX
)

// NotQueued is the Queue Position Info value of a client that is not in the queue (TS 24.380 §8.2.3.5).
const NotQueued uint8 = 254

// QueueInfo is a client's place in the floor request queue and the priority it waits with.
type QueueInfo struct {
	Position uint8 // 1 is next; NotQueued when not in the queue
	Priority uint8
}

// Dialect is the wire form of a call's floor messages. MCVideo's transmission control (TS 24.581 §9) is the same
// protocol as MCPTT's floor control (TS 24.380): RTCP APP packets whose fields 0-13 and cause codes are alike, so one
// state machine serves both. The differences are in the header and two fields: the APP name ("MCV0" client to
// server, "MCV1" server to client, "MCV2" both), the subtype numbers under each name, and the granted participant's
// SSRC, which is the Video SSRC field (23) instead of field 14. A Floor Ack names the message it acknowledges by name
// and subtype (fields 16 and 12).
type Dialect uint8

const (
	DialectMCPTT   Dialect = iota // "MCPT" (TS 24.380)
	DialectMCVideo                // "MCV0"/"MCV1"/"MCV2" (TS 24.581)
)

// videoCode is one message's place in TS 24.581 tables 9.2.2.1-1 to -3: its APP name and its subtype there.
type videoCode struct {
	name string
	sub  uint8
}

var (
	toVideo = map[Subtype]videoCode{
		FloorRequest:              {"MCV0", 0},  // Transmission Request
		FloorRelease:              {"MCV0", 2},  // Transmission Release
		FloorQueuePositionRequest: {"MCV0", 3},  // Queue Position Request
		FloorGranted:              {"MCV1", 0},  // Transmission Granted
		FloorDeny:                 {"MCV1", 1},  // Transmission Rejected
		FloorTaken:                {"MCV1", 2},  // Transmission Arbitration Taken
		FloorRevoke:               {"MCV1", 4},  // Transmission Revoked
		FloorQueuePositionInfo:    {"MCV1", 5},  // Queue Position Info
		FloorIdle:                 {"MCV1", 15}, // Transmission idle
		FloorAck:                  {"MCV2", 4},  // Transmission control ack
	}
	fromVideo = func() map[videoCode]Subtype {
		m := make(map[videoCode]Subtype, len(toVideo))
		for s, c := range toVideo {
			m[c] = s
		}
		return m
	}()
)

// Message is one floor control message. A field is sent when it is set: a non-nil pointer, a non-empty string.
type Message struct {
	Dialect      Dialect // how it is written on the wire (Parse sets it from the APP name)
	Subtype      Subtype
	AckRequested bool   // the sender asks for a Floor Ack
	SSRC         uint32 // the sender: the floor participant, or the floor control server

	Priority            *uint8     // Floor Priority (0 lowest .. 255 highest)
	Duration            *uint16    // Duration: seconds the granted party may talk
	RejectCause         *uint16    // Reject Cause (Floor Deny, Floor Revoke)
	RejectPhrase        string     // the Reject Cause field's optional text
	Queue               *QueueInfo // Queue Info
	GrantedParty        string     // Granted Party's Identity: who talks now
	PermissionToRequest *bool      // Permission to Request the Floor
	UserID              string     // User ID: an MCPTT ID
	QueueSize           *uint16    // Queue Size
	Sequence            *uint16    // Message Sequence Number (binds Floor Taken / Floor Idle messages together)
	QueuedUserID        string     // Queued User ID
	Source              *uint16    // Source: who sends a Floor Ack
	AckedType           *Subtype   // Message Type: the message a Floor Ack acknowledges
	Indicator           *uint16    // Floor Indicator bits
	GrantedSSRC         *uint32    // Audio SSRC of Granted Participant
}

// U8, U16, U32 and Bool make the pointers of optional fields: Message{Duration: arbiter.U16(30)}.
func U8(v uint8) *uint8    { return &v }
func U16(v uint16) *uint16 { return &v }
func U32(v uint32) *uint32 { return &v }
func Bool(v bool) *bool    { return &v }

const (
	rtcpVersion = 2
	ptAPP       = 204
	appName     = "MCPT"
	headerLen   = 12 // V/P/subtype, PT, length, SSRC, name
)

// Marshal encodes m as one RTCP APP packet, in m.Dialect.
func (m Message) Marshal() []byte {
	name, sub, ssrcField := appName, uint8(m.Subtype)&0x0f, uint8(fieldGrantedSSRC)
	if m.Dialect == DialectMCVideo {
		c := toVideo[m.Subtype]
		name, sub, ssrcField = c.name, c.sub&0x0f, fieldVideoSSRC
	}
	b := make([]byte, headerLen, 64)
	b[0] = rtcpVersion<<6 | sub
	if m.AckRequested {
		b[0] |= ackBit
	}
	b[1] = ptAPP
	binary.BigEndian.PutUint32(b[4:8], m.SSRC)
	copy(b[8:12], name)

	if m.Priority != nil {
		b = putField(b, fieldFloorPriority, []byte{*m.Priority, 0})
	}
	if m.Duration != nil {
		b = putField(b, fieldDuration, u16(*m.Duration))
	}
	if m.RejectCause != nil {
		b = putField(b, fieldRejectCause, append(u16(*m.RejectCause), m.RejectPhrase...))
	}
	if m.Queue != nil {
		b = putField(b, fieldQueueInfo, []byte{m.Queue.Position, m.Queue.Priority})
	}
	if m.GrantedParty != "" {
		b = putField(b, fieldGrantedParty, []byte(m.GrantedParty))
	}
	if m.PermissionToRequest != nil {
		v := uint16(0)
		if *m.PermissionToRequest {
			v = 1
		}
		b = putField(b, fieldPermissionToRequest, u16(v))
	}
	if m.UserID != "" {
		b = putField(b, fieldUserID, []byte(m.UserID))
	}
	if m.QueueSize != nil {
		b = putField(b, fieldQueueSize, u16(*m.QueueSize))
	}
	if m.Sequence != nil {
		b = putField(b, fieldSequence, u16(*m.Sequence))
	}
	if m.QueuedUserID != "" {
		b = putField(b, fieldQueuedUserID, []byte(m.QueuedUserID))
	}
	if m.Source != nil {
		b = putField(b, fieldSource, u16(*m.Source))
	}
	if m.AckedType != nil {
		if m.Dialect == DialectMCVideo {
			c := toVideo[*m.AckedType]
			b = putField(b, fieldMessageType, []byte{c.sub & 0x0f, 0})
			b = putField(b, fieldMessageName, []byte(c.name))
		} else {
			b = putField(b, fieldMessageType, []byte{uint8(*m.AckedType) & 0x0f, 0})
		}
	}
	if m.Indicator != nil {
		b = putField(b, fieldFloorIndicator, u16(*m.Indicator))
	}
	if m.GrantedSSRC != nil {
		b = putField(b, ssrcField, append(u32(*m.GrantedSSRC), 0, 0)) // 4 octets of SSRC, 2 spare
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)/4-1))
	return b
}

// putField appends one field: its ID, its length, its value, and zero padding to the next 32-bit boundary.
func putField(b []byte, id uint8, value []byte) []byte {
	if len(value) > 255 {
		value = value[:255] // a field's length is one octet
	}
	b = append(b, id, uint8(len(value)))
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// ErrNotFloor is returned for an RTCP packet that is not a floor control message (another APP name, another type).
var ErrNotFloor = errors.New("not an MCPT floor control message")

// Parse decodes the first RTCP packet in b as a floor control message. A field it does not know is skipped, so a
// newer client's extra fields do not break an older server.
func Parse(b []byte) (Message, error) {
	if len(b) < 4 {
		return Message{}, fmt.Errorf("RTCP packet of %d octets", len(b))
	}
	if b[0]>>6 != rtcpVersion {
		return Message{}, fmt.Errorf("RTCP version %d, want 2", b[0]>>6)
	}
	if b[1] != ptAPP { // a sender or receiver report: not ours, and it may be shorter than an APP header
		return Message{}, ErrNotFloor
	}
	if len(b) < headerLen {
		return Message{}, fmt.Errorf("floor message of %d octets: shorter than its %d-octet header", len(b), headerLen)
	}
	name := string(b[8:12])
	dialect := DialectMCPTT
	switch name {
	case appName:
	case "MCV0", "MCV1", "MCV2":
		dialect = DialectMCVideo
	default:
		return Message{}, ErrNotFloor
	}
	size := (int(binary.BigEndian.Uint16(b[2:4])) + 1) * 4
	if size > len(b) || size < headerLen {
		return Message{}, fmt.Errorf("floor message says %d octets, has %d", size, len(b))
	}
	end := size
	if b[0]&padBit != 0 { // RTCP padding: its last octet says how many octets to drop (RFC 3550 §6.4.1)
		end -= int(b[size-1])
		if end < headerLen {
			return Message{}, fmt.Errorf("floor message padding of %d octets is longer than the message", b[size-1])
		}
	}
	m := Message{
		Dialect:      dialect,
		Subtype:      Subtype(b[0] & 0x0f),
		AckRequested: b[0]&ackBit != 0,
		SSRC:         binary.BigEndian.Uint32(b[4:8]),
	}
	if dialect == DialectMCVideo {
		s, ok := fromVideo[videoCode{name, b[0] & 0x0f}]
		if !ok {
			return Message{}, ErrNotFloor // a transmission control message this server does not take: ignored (§9.1.4)
		}
		m.Subtype = s
	}
	var ackedName string // MCVideo: the APP name of the acknowledged message
	for p := headerLen; p+2 <= end; {
		id, n := b[p], int(b[p+1])
		if p+2+n > end {
			return Message{}, fmt.Errorf("field %d of %d octets runs past the message", id, n)
		}
		v := b[p+2 : p+2+n]
		switch {
		case dialect == DialectMCVideo && id == fieldGrantedSSRC:
			// the Audio SSRC of the Transmitting User: video calls carry video only here
		case dialect == DialectMCVideo && id == fieldVideoSSRC:
			if n >= 4 {
				m.GrantedSSRC = U32(binary.BigEndian.Uint32(v))
			}
		case dialect == DialectMCVideo && id == fieldMessageName:
			ackedName = string(v)
		default:
			if err := m.setField(id, v); err != nil {
				return Message{}, err
			}
		}
		p += (2 + n + 3) / 4 * 4 // the field and its padding
	}
	if dialect == DialectMCVideo && m.AckedType != nil { // the acknowledged message's number is per name
		if ackedName == "" {
			ackedName = "MCV1" // what a participant acknowledges: a message of the server
		}
		s, ok := fromVideo[videoCode{ackedName, uint8(*m.AckedType)}]
		if !ok {
			return Message{}, fmt.Errorf("transmission control ack of unknown message %s/%d", ackedName, *m.AckedType)
		}
		m.AckedType = &s
	}
	return m, nil
}

// ParseAll decodes every floor control message in a compound RTCP packet (RFC 3550 §6.1), skipping the other RTCP
// packets in it (sender and receiver reports).
func ParseAll(b []byte) ([]Message, error) {
	var out []Message
	for len(b) >= 4 {
		size := (int(binary.BigEndian.Uint16(b[2:4])) + 1) * 4
		if size > len(b) {
			return out, fmt.Errorf("RTCP packet says %d octets, %d left", size, len(b))
		}
		m, err := Parse(b[:size])
		switch {
		case errors.Is(err, ErrNotFloor):
		case err != nil:
			return out, err
		default:
			out = append(out, m)
		}
		b = b[size:]
	}
	return out, nil
}

func (m *Message) setField(id uint8, v []byte) error {
	need := func(n int) error {
		if len(v) < n {
			return fmt.Errorf("field %d of %d octets, want at least %d", id, len(v), n)
		}
		return nil
	}
	switch id {
	case fieldFloorPriority:
		if err := need(1); err != nil {
			return err
		}
		m.Priority = U8(v[0])
	case fieldDuration:
		if err := need(2); err != nil {
			return err
		}
		m.Duration = U16(binary.BigEndian.Uint16(v))
	case fieldRejectCause:
		if err := need(2); err != nil {
			return err
		}
		m.RejectCause, m.RejectPhrase = U16(binary.BigEndian.Uint16(v)), string(v[2:])
	case fieldQueueInfo:
		if err := need(2); err != nil {
			return err
		}
		m.Queue = &QueueInfo{Position: v[0], Priority: v[1]}
	case fieldGrantedParty:
		m.GrantedParty = string(v)
	case fieldPermissionToRequest:
		if err := need(2); err != nil {
			return err
		}
		m.PermissionToRequest = Bool(binary.BigEndian.Uint16(v) != 0)
	case fieldUserID:
		m.UserID = string(v)
	case fieldQueueSize:
		if err := need(2); err != nil {
			return err
		}
		m.QueueSize = U16(binary.BigEndian.Uint16(v))
	case fieldSequence:
		if err := need(2); err != nil {
			return err
		}
		m.Sequence = U16(binary.BigEndian.Uint16(v))
	case fieldQueuedUserID:
		m.QueuedUserID = string(v)
	case fieldSource:
		if err := need(2); err != nil {
			return err
		}
		m.Source = U16(binary.BigEndian.Uint16(v))
	case fieldMessageType:
		if err := need(1); err != nil {
			return err
		}
		t := Subtype(v[0] & 0x0f)
		m.AckedType = &t
	case fieldFloorIndicator:
		if err := need(2); err != nil {
			return err
		}
		m.Indicator = U16(binary.BigEndian.Uint16(v))
	case fieldGrantedSSRC:
		if err := need(4); err != nil {
			return err
		}
		m.GrantedSSRC = U32(binary.BigEndian.Uint32(v))
	}
	return nil
}
