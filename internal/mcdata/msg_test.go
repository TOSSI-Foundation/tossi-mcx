// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	conv = ID{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x91, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}
	msg1 = ID{0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x42, 0x22, 0xa2, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22}
)

// The octets of TS 24.282 §15.1.2: type, 5 octets of time, conversation and message IDs, then the optional IEs.
func TestSDSSignallingOctets(t *testing.T) {
	sender := "sip:alice@mcx.example"
	m := &Signalling{Type: TypeSDSSignalling, Time: 0x0102030405, Conversation: conv, Message: msg1,
		InReplyTo: &conv, Disposition: WantDeliveryAndRead, Sender: sender}
	want := "01" + "0102030405" + hex.EncodeToString(conv[:]) + hex.EncodeToString(msg1[:]) +
		"21" + hex.EncodeToString(conv[:]) + // InReplyTo (TV)
		"83" + // SDS disposition request (type 1): delivery and read
		"51" + "0015" + hex.EncodeToString([]byte(sender)) // sender (TLV-E)
	if got := hex.EncodeToString(m.Marshal()); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	back, err := ParseSignalling(mustHex(t, want))
	if err != nil || !reflect.DeepEqual(back, m) {
		t.Fatalf("parse: %+v %v", back, err)
	}
}

func TestFDSignallingRoundTrip(t *testing.T) {
	app := byte(7)
	m := &Signalling{Type: TypeFDSignalling, Time: 1_762_900_000, Conversation: conv, Message: msg1, AppID: &app,
		Disposition: WantDownloadComplete, Mandatory: true,
		File:     &Payload{Type: ContentFileURL, Data: []byte("https://192.168.1.111:8443/mcdata/files/0123456789abcdef0123456789abcdef")},
		Metadata: []byte("photo.jpg, 2 MB"), Other: []RawIE{{0x7e, 0x00, 0x02, 0xaa, 0xbb}}}
	back, err := ParseSignalling(m.Marshal())
	if err != nil || !reflect.DeepEqual(back, m) {
		t.Fatalf("got %+v %v", back, err)
	}
	// the protection bits ride on the type octet and are not part of the type
	b := m.Marshal()
	b[0] |= 0xc0
	if p, err := ParseSignalling(b); err != nil || p.Type != TypeFDSignalling || p.Flags != 0xc0 {
		t.Fatalf("flags: %+v %v", p, err)
	}
}

func TestDataPayload(t *testing.T) {
	m := &DataPayload{Payloads: []Payload{{ContentText, []byte("on scene, two casualties")}, {ContentLocation, []byte{1, 2, 3, 4, 5, 6}}}}
	b := m.Marshal()
	if b[0] != 0x03 || b[1] != 2 || b[2] != 0x78 || b[3] != 0 || b[4] != 25 || b[5] != ContentText {
		t.Fatalf("octets %x", b[:6])
	}
	back, err := ParseDataPayload(b)
	if err != nil || !reflect.DeepEqual(back, m) || back.Size() != 24+6 {
		t.Fatalf("got %+v %v", back, err)
	}
	b[1] = 3 // three announced, two sent
	if _, err := ParseDataPayload(b); err == nil {
		t.Fatal("a wrong payload count was taken")
	}
	if _, err := ParseDataPayload([]byte{0x03, 0}); err == nil {
		t.Fatal("zero payloads (reserved) was taken")
	}
}

func TestNotificationRoundTrip(t *testing.T) {
	for _, n := range []*Notification{
		{Type: TypeSDSNotification, Disposition: Read, Time: 5, Conversation: conv, Message: msg1, Sender: "sip:bob@mcx.example"},
		{Type: TypeFDNotification, Disposition: DownloadCompleted, Time: 6, Conversation: conv, Message: msg1},
	} {
		back, err := ParseNotification(n.Marshal())
		if err != nil || !reflect.DeepEqual(back, n) {
			t.Fatalf("got %+v %v", back, err)
		}
	}
}

func TestReservedAndUnknownAreRefused(t *testing.T) {
	base := (&Signalling{Type: TypeSDSSignalling, Conversation: conv, Message: msg1}).Marshal()
	for name, b := range map[string][]byte{
		"disposition request 0":        append(bytes.Clone(base), 0x80),
		"disposition request 4":        append(bytes.Clone(base), 0x84),
		"unknown element":              append(bytes.Clone(base), 0x33, 0x01),
		"cut TLV-E":                    append(bytes.Clone(base), 0x51, 0x00, 0x09, 'x'),
		"cut InReplyTo":                append(bytes.Clone(base), 0x21, 1, 2),
		"empty sender":                 append(bytes.Clone(base), 0x51, 0x00, 0x00),
		"not a signalling payload":     append([]byte{0x03}, base[1:]...),
		"too short":                    base[:20],
		"FD: reserved mandatory value": append((&Signalling{Type: TypeFDSignalling, Conversation: conv, Message: msg1}).Marshal(), 0xa2),
	} {
		if _, err := ParseSignalling(b); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	n := (&Notification{Type: TypeSDSNotification, Disposition: Delivered, Conversation: conv, Message: msg1}).Marshal()
	n[1] = 9
	if _, err := ParseNotification(n); err == nil {
		t.Error("a reserved notification type was taken")
	}
}

func TestNewIDIsAVersion4UUID(t *testing.T) {
	a, b := NewID(), NewID()
	if a == b || a[6]>>4 != 4 || a[8]>>6 != 2 {
		t.Fatalf("%s %s", a, b)
	}
}

func TestInfoRoundTripAndTheSpecExample(t *testing.T) {
	i := Info{RequestType: GroupSDS, RequestURI: "sip:fire-team@mcx.example", CallingUser: "sip:alice@mcx.example",
		CallingGroup: "sip:fire-team@mcx.example", ClientID: "urn:uuid:1"}
	back, err := ParseInfo(i.Marshal())
	if err != nil || back != i {
		t.Fatalf("got %+v %v\n%s", back, err, i.Marshal())
	}
	// TS 24.282 clause 4.x example 5 (as an app may send it: no namespace)
	ex := `<?xml version="1.0"?><mcdatainfo><mcdata-Params><request-type>group-sds</request-type>` +
		`<mcdata-request-uri type="Normal"><mcdataURI>sip:group123@mcdataoperator1.com</mcdataURI></mcdata-request-uri>` +
		`</mcdata-Params></mcdatainfo>`
	got, err := ParseInfo([]byte(ex))
	if err != nil || got.RequestType != GroupSDS || got.RequestURI != "sip:group123@mcdataoperator1.com" || !got.IsGroup() {
		t.Fatalf("example: %+v %v", got, err)
	}
	if _, err := ParseInfo([]byte("<mcdatainfo><mcdata-Params>")); err == nil {
		t.Fatal("broken XML taken")
	}
}

func TestTargets(t *testing.T) {
	got, err := ParseTargets(MarshalTargets("sip:bob@mcx.example", `sip:"odd"@x`))
	if err != nil || !reflect.DeepEqual(got, []string{"sip:bob@mcx.example", `sip:"odd"@x`}) {
		t.Fatalf("got %q %v", got, err)
	}
}

// Random octets never panic the readers.
func FuzzParse(f *testing.F) {
	f.Add((&Signalling{Type: TypeSDSSignalling, Conversation: conv, Message: msg1, Sender: "sip:a@b"}).Marshal())
	f.Add((&DataPayload{Payloads: []Payload{{ContentText, []byte("hi")}}}).Marshal())
	f.Add((&Notification{Type: TypeSDSNotification, Disposition: Read, Conversation: conv, Message: msg1}).Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseSignalling(b)
		_, _ = ParseDataPayload(b)
		_, _ = ParseNotification(b)
		_, _ = ParseInfo(b)
		_, _ = ParseTargets(b)
	})
}
