// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// an MCPTT client's offer: AMR-WB first, a video line it declines itself, the floor control line
const clientOffer = "v=0\r\n" +
	"o=alice 2890844526 2890844526 IN IP4 192.168.100.2\r\n" +
	"s=-\r\n" +
	"c=IN IP4 192.168.100.2\r\n" +
	"t=0 0\r\n" +
	"m=audio 49170 RTP/AVP 97 0 101\r\n" +
	"a=rtpmap:97 AMR-WB/16000/1\r\n" +
	"a=fmtp:97 mode-change-capability=2;max-red=0\r\n" +
	"a=rtpmap:101 telephone-event/16000\r\n" +
	"m=video 0 RTP/AVP 98\r\n" +
	"a=rtpmap:98 H264/90000\r\n" +
	"m=application 49174 udp MCPTT\r\n" +
	"a=fmtp:MCPTT mc_queueing;mc_priority=5;mc_implicit_request\r\n"

func TestParseOfferReadsAudioAndFloorControl(t *testing.T) {
	o, err := ParseOffer([]byte(clientOffer))
	if err != nil {
		t.Fatal(err)
	}
	if o.IP != netip.MustParseAddr("192.168.100.2") || o.MediaPort != 49170 || o.FloorPort != 49174 {
		t.Fatalf("read %v :%d, floor :%d", o.IP, o.MediaPort, o.FloorPort)
	}
	want := []Format{
		{PT: 97, Name: "AMR-WB/16000/1", Fmtp: "mode-change-capability=2;max-red=0"},
		{PT: 0, Name: "PCMU/8000"}, // static: no a=rtpmap needed
		{PT: 101, Name: "telephone-event/16000"},
	}
	if !reflect.DeepEqual(o.Formats, want) {
		t.Fatalf("formats %+v", o.Formats)
	}
	f := o.Floor
	if !f.Queueing || f.Priority == nil || *f.Priority != 5 || !f.ImplicitRequest || f.Granted {
		t.Fatalf("floor parameters %+v", f)
	}
	if !o.Formats[0].Same("amr-wb/16000") || o.Formats[0].Same("AMR/8000") {
		t.Fatal("format names compare wrong")
	}
}

func TestAMediaLevelAddressWinsOverTheSessionOne(t *testing.T) {
	sdp := strings.Replace(clientOffer, "a=rtpmap:97", "c=IN IP4 10.45.0.7\r\na=rtpmap:97", 1)
	o, err := ParseOffer([]byte(sdp))
	if err != nil || o.IP != netip.MustParseAddr("10.45.0.7") {
		t.Fatalf("%v, %v", o.IP, err)
	}
}

func TestParseOfferRefusesWhatCannotBeServed(t *testing.T) {
	for _, c := range []struct{ name, sdp, want string }{
		{"no audio", "v=0\r\nc=IN IP4 1.2.3.4\r\nm=application 5000 udp MCPTT\r\n", "no audio stream"},
		{"audio declined", "v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 0 RTP/AVP 0\r\n", "no audio stream"},
		{"no address", "v=0\r\nm=audio 5000 RTP/AVP 0\r\n", "no address"},
		{"address 0.0.0.0", "v=0\r\nc=IN IP4 0.0.0.0\r\nm=audio 5000 RTP/AVP 0\r\n", "no address"},
		{"unnamed dynamic format", "v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 5000 RTP/AVP 96\r\n", "no format with a known name"},
		{"bad c= line", "v=0\r\nc=IN IP4 nowhere\r\nm=audio 5000 RTP/AVP 0\r\n", "c=IN IP4 nowhere"},
		{"short m= line", "v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 5000\r\n", "m= needs"},
		{"bad priority", strings.Replace(clientOffer, "mc_priority=5", "mc_priority=300", 1), "mc_priority=\"300\""},
	} {
		_, err := ParseOffer([]byte(c.sdp))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// The answer has the offer's three lines in its order: audio and floor control accepted, video declined.
func TestAnswerMirrorsTheOffersLines(t *testing.T) {
	o, err := ParseOffer([]byte(clientOffer))
	if err != nil {
		t.Fatal(err)
	}
	a := Answer{
		IP: netip.MustParseAddr("192.168.1.111"), SessionID: 42,
		MediaPort: 40000, Format: o.Formats[0], FloorPort: 40002,
		Floor: FloorParams{Queueing: true, ImplicitRequest: true},
	}.Marshal(o)
	want := "v=0\r\n" +
		"o=- 42 42 IN IP4 192.168.1.111\r\n" +
		"s=TossiCore MCX\r\n" +
		"c=IN IP4 192.168.1.111\r\n" +
		"t=0 0\r\n" +
		"m=audio 40000 RTP/AVP 97\r\n" +
		"a=rtpmap:97 AMR-WB/16000/1\r\n" +
		"a=fmtp:97 mode-change-capability=2;max-red=0\r\n" +
		"a=sendrecv\r\n" +
		"m=video 0 RTP/AVP 98\r\n" +
		"m=application 40002 udp MCPTT\r\n" +
		"a=fmtp:MCPTT mc_queueing;mc_implicit_request\r\n"
	if string(a) != want {
		t.Fatalf("answer:\n%s\nwant:\n%s", a, want)
	}
	// and a client can read it back
	back, err := ParseOffer(a)
	if err != nil || back.MediaPort != 40000 || back.FloorPort != 40002 || !back.Floor.Queueing {
		t.Fatalf("the answer read back: %+v, %v", back, err)
	}
}

func TestParseInfoReadsTheGroupAskedFor(t *testing.T) {
	doc := `<?xml version="1.0" encoding="UTF-8"?>
<mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <mcptt-Params>
    <session-type>chat</session-type>
    <mcptt-request-uri type="Normal"><mcpttURI>sip:fire-team@mcx.example</mcpttURI></mcptt-request-uri>
    <mcptt-calling-user-id type="Normal"><mcpttURI>sip:alice@mcx.example</mcpttURI></mcptt-calling-user-id>
  </mcptt-Params>
</mcpttinfo>`
	info, err := ParseInfo([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if info != (Info{SessionType: "chat", RequestURI: "sip:fire-team@mcx.example", CallingUser: "sip:alice@mcx.example"}) {
		t.Fatalf("read %+v", info)
	}

	enc := strings.Replace(doc, `<mcptt-request-uri type="Normal">`, `<mcptt-request-uri type="Encrypted">`, 1)
	if _, err := ParseInfo([]byte(enc)); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("encrypted info: %v", err)
	}
	if _, err := ParseInfo([]byte("<resource-lists/>")); err == nil {
		t.Fatal("another document accepted")
	}
}
