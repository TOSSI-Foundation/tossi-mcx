// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package mcdata is TossiCore MCX's data service (TS 24.282): short data (SDS: text, small binary, location) and
// file distribution (FD over HTTP) between users and to groups, with delivery, read and download notifications.
// Messages travel as SIP MESSAGEs over each client's own TLS flow; files go through the content server (files.go).
package mcdata

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// MessageType is the first octet of an MCData message (TS 24.282 §15.2.2). Its bits 7 and 8 say whether the message
// is protected and authenticated end to end (TS 33.180); they are not part of the type.
type MessageType byte

const (
	TypeSDSSignalling   MessageType = 0x01 // SDS SIGNALLING PAYLOAD
	TypeFDSignalling    MessageType = 0x02 // FD SIGNALLING PAYLOAD
	TypeDataPayload     MessageType = 0x03 // DATA PAYLOAD
	TypeSDSNotification MessageType = 0x05 // SDS NOTIFICATION
	TypeFDNotification  MessageType = 0x06 // FD NOTIFICATION

	typeBits = 0x3f // the type; 0x40 protected, 0x80 authenticated
)

// What the sender asks to hear back (§15.2.3 SDS, §15.2.4 FD).
const (
	WantDelivery         byte = 1
	WantRead             byte = 2
	WantDeliveryAndRead  byte = 3
	WantDownloadComplete byte = 1 // FD
)

// SDS disposition notification types (§15.2.5).
const (
	Undelivered          byte = 1
	Delivered            byte = 2
	Read                 byte = 3
	DeliveredAndRead     byte = 4
	DispositionPrevented byte = 5
)

// FD disposition notification types (§15.2.6).
const (
	DownloadAccepted  byte = 1
	DownloadRejected  byte = 2
	DownloadCompleted byte = 3
	DownloadDeferred  byte = 4
)

// Payload content types (§15.2.13).
const (
	ContentText       byte = 1
	ContentBinary     byte = 2
	ContentHyperlinks byte = 3
	ContentFileURL    byte = 4
	ContentLocation   byte = 5
)

// Information element identifiers used here (§15.1).
const (
	ieInReplyTo     = 0x21 // TV, 17 octets
	ieAppID         = 0x22 // TV, 2 octets
	ieSDSDispReq    = 0x80 // type 1: IEI in the high half-octet, value in the low
	ieFDDispReq     = 0x90 // type 1
	ieMandatoryDl   = 0xA0 // type 1
	iePayload       = 0x78 // TLV-E
	ieMetadata      = 0x79 // TLV-E
	ieProtected     = 0x7A // TLV-E: Security parameters and Payload (TS 33.180), carried as it is
	ieSenderUserID  = 0x51 // TLV-E
	maxIdentity     = 512  // octets of a sender identity taken
	maxPayloadData  = 65534
	minMessageBytes = 1 + 5 + 16 + 16
)

// ID is a Conversation ID or Message ID: a UUID (RFC 9562).
type ID [16]byte

// NewID is a random (version 4) UUID.
func NewID() ID {
	var id ID
	if _, err := rand.Read(id[:]); err != nil {
		panic("mcdata: no random source: " + err.Error())
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return id
}

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// Payload is one Payload IE: what it holds, and the data.
type Payload struct {
	Type byte // ContentText ...
	Data []byte
}

// RawIE is an optional information element this server does not read (an extended application ID, a user
// location, an application metadata container ...): kept whole, so a message is relayed as it was sent.
type RawIE []byte

// Signalling is an SDS or FD SIGNALLING PAYLOAD message (§15.1.2, §15.1.3): the envelope of one message.
type Signalling struct {
	Type         MessageType // TypeSDSSignalling or TypeFDSignalling
	Flags        byte        // bits 7 and 8 of the type octet, as sent
	Time         uint64      // when it was sent: seconds since 1970 UTC (40 bits)
	Conversation ID
	Message      ID
	InReplyTo    *ID
	AppID        *byte    // set: for an application, not for the user to read
	Disposition  byte     // what the sender wants back: 0 nothing, Want...
	Mandatory    bool     // FD: the file must be downloaded at once
	File         *Payload // FD: the file URL (ContentFileURL)
	Metadata     []byte   // FD: the file's description
	Sender       string   // the sender's MCData ID, when the client gives it
	Other        []RawIE
}

// DataPayload is a DATA PAYLOAD message (§15.1.4): the user's content of an SDS.
type DataPayload struct {
	Flags     byte
	Payloads  []Payload
	Protected []RawIE // end-to-end protected payloads (TS 33.180): carried, not read
}

// Notification is an SDS or FD NOTIFICATION message (§15.1.5, §15.1.6): delivered, read, downloaded ...
type Notification struct {
	Type         MessageType // TypeSDSNotification or TypeFDNotification
	Flags        byte
	Disposition  byte // Undelivered ... or Download...
	Time         uint64
	Conversation ID
	Message      ID // the message it is about
	AppID        *byte
	Sender       string // who sends the notification (the recipient of the message)
	Other        []RawIE
}

var (
	errShort    = errors.New("mcdata: message too short")
	errReserved = errors.New("mcdata: reserved value")
)

// PeekType is the type of an MCData message, without its protection bits.
func PeekType(b []byte) (MessageType, error) {
	if len(b) == 0 {
		return 0, errShort
	}
	return MessageType(b[0] & typeBits), nil
}

// ParseSignalling reads an SDS or FD SIGNALLING PAYLOAD message.
func ParseSignalling(b []byte) (*Signalling, error) {
	if len(b) < minMessageBytes {
		return nil, errShort
	}
	m := &Signalling{Type: MessageType(b[0] & typeBits), Flags: b[0] &^ typeBits}
	if m.Type != TypeSDSSignalling && m.Type != TypeFDSignalling {
		return nil, fmt.Errorf("mcdata: message type %d is not a signalling payload", m.Type)
	}
	m.Time = uint40(b[1:6])
	copy(m.Conversation[:], b[6:22])
	copy(m.Message[:], b[22:38])
	err := walkIEs(b[38:], func(iei byte, v []byte, whole []byte) error {
		switch {
		case iei == ieInReplyTo:
			var id ID
			copy(id[:], v)
			m.InReplyTo = &id
		case iei == ieAppID:
			a := v[0]
			m.AppID = &a
		case iei == ieSDSDispReq && m.Type == TypeSDSSignalling:
			if v[0] < WantDelivery || v[0] > WantDeliveryAndRead {
				return errReserved
			}
			m.Disposition = v[0]
		case iei == ieFDDispReq && m.Type == TypeFDSignalling:
			if v[0] != WantDownloadComplete {
				return errReserved
			}
			m.Disposition = v[0]
		case iei == ieMandatoryDl && m.Type == TypeFDSignalling:
			if v[0] != 1 {
				return errReserved
			}
			m.Mandatory = true
		case iei == iePayload && m.Type == TypeFDSignalling:
			p, err := readPayload(v)
			if err != nil {
				return err
			}
			m.File = &p
		case iei == ieMetadata && m.Type == TypeFDSignalling:
			m.Metadata = append([]byte(nil), v...)
		case iei == ieSenderUserID:
			if len(v) == 0 || len(v) > maxIdentity {
				return errors.New("mcdata: sender identity length")
			}
			m.Sender = string(v)
		default:
			m.Other = append(m.Other, append(RawIE(nil), whole...))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Marshal is the message's octets.
func (m *Signalling) Marshal() []byte {
	b := make([]byte, 0, 64)
	b = append(b, byte(m.Type)|m.Flags)
	b = putUint40(b, m.Time)
	b = append(b, m.Conversation[:]...)
	b = append(b, m.Message[:]...)
	if m.InReplyTo != nil {
		b = append(b, ieInReplyTo)
		b = append(b, m.InReplyTo[:]...)
	}
	if m.AppID != nil {
		b = append(b, ieAppID, *m.AppID)
	}
	if m.Disposition != 0 {
		if m.Type == TypeFDSignalling {
			b = append(b, ieFDDispReq|m.Disposition&0x0f)
		} else {
			b = append(b, ieSDSDispReq|m.Disposition&0x0f)
		}
	}
	if m.Type == TypeFDSignalling {
		if m.Mandatory {
			b = append(b, ieMandatoryDl|1)
		}
		if m.File != nil {
			b = putTLVE(b, iePayload, append([]byte{m.File.Type}, m.File.Data...))
		}
		if m.Metadata != nil {
			b = putTLVE(b, ieMetadata, m.Metadata)
		}
	}
	for _, o := range m.Other {
		b = append(b, o...)
	}
	if m.Sender != "" {
		b = putTLVE(b, ieSenderUserID, []byte(m.Sender))
	}
	return b
}

// ParseDataPayload reads a DATA PAYLOAD message: the number of payloads must match the payloads in it.
func ParseDataPayload(b []byte) (*DataPayload, error) {
	if len(b) < 2 {
		return nil, errShort
	}
	m := &DataPayload{Flags: b[0] &^ typeBits}
	if MessageType(b[0]&typeBits) != TypeDataPayload {
		return nil, errors.New("mcdata: not a data payload")
	}
	n := int(b[1])
	if n == 0 {
		return nil, errReserved // 1 to 255
	}
	err := walkIEs(b[2:], func(iei byte, v []byte, whole []byte) error {
		switch iei {
		case iePayload:
			p, err := readPayload(v)
			if err != nil {
				return err
			}
			m.Payloads = append(m.Payloads, p)
		case ieProtected:
			m.Protected = append(m.Protected, append(RawIE(nil), whole...))
		default:
			return fmt.Errorf("mcdata: element %#x in a data payload", iei)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(m.Payloads)+len(m.Protected) != n {
		return nil, fmt.Errorf("mcdata: %d payloads announced, %d sent", n, len(m.Payloads)+len(m.Protected))
	}
	return m, nil
}

// Marshal is the message's octets.
func (m *DataPayload) Marshal() []byte {
	b := []byte{byte(TypeDataPayload) | m.Flags, byte(len(m.Payloads) + len(m.Protected))}
	for _, p := range m.Payloads {
		b = putTLVE(b, iePayload, append([]byte{p.Type}, p.Data...))
	}
	for _, p := range m.Protected {
		b = append(b, p...)
	}
	return b
}

// Size is the octets of user data in it: what the SDS size limit counts.
func (m *DataPayload) Size() int {
	n := 0
	for _, p := range m.Payloads {
		n += len(p.Data)
	}
	for _, p := range m.Protected {
		n += len(p)
	}
	return n
}

// ParseNotification reads an SDS or FD NOTIFICATION message.
func ParseNotification(b []byte) (*Notification, error) {
	if len(b) < minMessageBytes+1 {
		return nil, errShort
	}
	m := &Notification{Type: MessageType(b[0] & typeBits), Flags: b[0] &^ typeBits, Disposition: b[1]}
	switch m.Type {
	case TypeSDSNotification:
		if m.Disposition < Undelivered || m.Disposition > DispositionPrevented {
			return nil, errReserved
		}
	case TypeFDNotification:
		if m.Disposition < DownloadAccepted || m.Disposition > DownloadDeferred {
			return nil, errReserved
		}
	default:
		return nil, fmt.Errorf("mcdata: message type %d is not a notification", m.Type)
	}
	m.Time = uint40(b[2:7])
	copy(m.Conversation[:], b[7:23])
	copy(m.Message[:], b[23:39])
	err := walkIEs(b[39:], func(iei byte, v []byte, whole []byte) error {
		switch iei {
		case ieAppID:
			a := v[0]
			m.AppID = &a
		case ieSenderUserID:
			if len(v) == 0 || len(v) > maxIdentity {
				return errors.New("mcdata: sender identity length")
			}
			m.Sender = string(v)
		default:
			m.Other = append(m.Other, append(RawIE(nil), whole...))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Marshal is the message's octets.
func (m *Notification) Marshal() []byte {
	b := []byte{byte(m.Type) | m.Flags, m.Disposition}
	b = putUint40(b, m.Time)
	b = append(b, m.Conversation[:]...)
	b = append(b, m.Message[:]...)
	if m.AppID != nil {
		b = append(b, ieAppID, *m.AppID)
	}
	for _, o := range m.Other {
		b = append(b, o...)
	}
	if m.Sender != "" {
		b = putTLVE(b, ieSenderUserID, []byte(m.Sender))
	}
	return b
}

// walkIEs reads the optional information elements in b, calling f with each one's IEI, value and whole octets.
// Type 1 (IEI in the high half-octet: bit 8 set) is one octet; 0x21 and 0x22 are TV of fixed length; 0x50-0x7F are
// TLV-E (a 2-octet length). Anything else cannot be skipped safely, so the message is refused.
func walkIEs(b []byte, f func(iei byte, v, whole []byte) error) error {
	for len(b) > 0 {
		iei := b[0]
		var v, whole []byte
		switch {
		case iei&0x80 != 0:
			whole, v = b[:1], []byte{iei & 0x0f}
			iei &= 0xf0
		case iei == ieInReplyTo:
			if len(b) < 17 {
				return errShort
			}
			whole, v = b[:17], b[1:17]
		case iei == ieAppID:
			if len(b) < 2 {
				return errShort
			}
			whole, v = b[:2], b[1:2]
		case iei >= 0x50 && iei <= 0x7f:
			if len(b) < 3 {
				return errShort
			}
			n := int(binary.BigEndian.Uint16(b[1:3]))
			if len(b) < 3+n {
				return errShort
			}
			whole, v = b[:3+n], b[3:3+n]
		default:
			return fmt.Errorf("mcdata: unknown element %#x", iei)
		}
		if err := f(iei, v, whole); err != nil {
			return err
		}
		b = b[len(whole):]
	}
	return nil
}

func readPayload(v []byte) (Payload, error) {
	if len(v) < 1 {
		return Payload{}, errShort
	}
	if v[0] == 0 {
		return Payload{}, errReserved
	}
	return Payload{Type: v[0], Data: append([]byte(nil), v[1:]...)}, nil
}

func putTLVE(b []byte, iei byte, v []byte) []byte {
	if len(v) > 0xffff {
		v = v[:0xffff] // never reached: payloads are limited before
	}
	b = append(b, iei, byte(len(v)>>8), byte(len(v)))
	return append(b, v...)
}

func uint40(b []byte) uint64 {
	return uint64(b[0])<<32 | uint64(b[1])<<24 | uint64(b[2])<<16 | uint64(b[3])<<8 | uint64(b[4])
}

func putUint40(b []byte, v uint64) []byte {
	return append(b, byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
