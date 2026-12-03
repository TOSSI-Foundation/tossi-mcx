// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
)

const (
	videoURI   = "sip:mcvideo@" + domain
	videoOffer = "v=0\r\no=- 1 1 IN IP4 10.9.9.9\r\ns=-\r\nc=IN IP4 10.9.9.9\r\nt=0 0\r\n" +
		"m=video 51000 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1\r\n" +
		"m=application 51002 udp MCVideo\r\na=fmtp:MCVideo mc_queueing\r\n"
)

func videoInfo(sessionType, target string) string {
	return `<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params><session-type>` +
		sessionType + `</session-type><mcvideo-request-uri type="Normal"><mcvideoURI>` + target +
		`</mcvideoURI></mcvideo-request-uri></mcvideo-Params></mcvideoinfo>`
}

func (c *client) videoInvite(token, callID, ruri, sessionType, info string) response {
	c.t.Helper()
	body := "--mcx\r\nContent-Type: application/sdp\r\n\r\n" + videoOffer +
		"\r\n--mcx\r\nContent-Type: " + session.VideoInfoContentType + "\r\n\r\n" + info + "\r\n--mcx--\r\n"
	return c.request("INVITE", ruri, callID, []string{contact(c), "Authorization: Bearer " + token},
		"multipart/mixed;boundary=mcx", body)
}

// A video call over the wire: an INVITE to the MCVideo PSI with an <mcvideoinfo> joins the group's video call (an H.264
// answer with transmission control); the same INVITE to the MCPTT PSI is refused, and an invitation to a
// pre-arranged video call comes from the MCVideo PSI with the call's <mcvideoinfo>.
func TestAVideoCallOverTheWire(t *testing.T) {
	e, calls := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")

	if res := a.videoInvite("alice", "v-0", psiURI, "chat", videoInfo("chat", fireTeam)); res.status != 488 {
		t.Fatalf("video to the MCPTT PSI: %d", res.status)
	}
	res := a.videoInvite("alice", "v-1", videoURI, "chat", videoInfo("chat", fireTeam))
	if res.status != 200 || !strings.Contains(res.body, "m=video ") || !strings.Contains(res.body, " udp MCVideo") ||
		!strings.Contains(res.body, "a=rtcp-fb:96 nack pli") {
		t.Fatalf("video join: %d\n%s", res.status, res.body)
	}

	res = b.videoInvite("bob", "v-2", videoURI, "prearranged", videoInfo("prearranged", fireTeam))
	if res.status != 200 {
		t.Fatalf("bob joins the running video call: %d", res.status)
	}
	if n, m := calls.Stats(); n != 1 || m != 2 {
		t.Fatalf("calls %d members %d: want one video call with both", n, m)
	}
	_ = res
}

// A pre-arranged video call invites the other members from the MCVideo PSI, with an <mcvideoinfo>.
func TestAVideoInvitationComesFromTheVideoService(t *testing.T) {
	e, _ := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")
	if res := a.videoInvite("alice", "pv-1", videoURI, "prearranged", videoInfo("prearranged", fireTeam)); res.status != 200 {
		t.Fatalf("initiator: %d", res.status)
	}
	inv := b.readRequest("INVITE")
	if !strings.Contains(inv.headers["from"], "sip:mcvideo@") || !strings.HasPrefix(inv.headers["content-type"], session.VideoInfoContentType) {
		t.Fatalf("invitation From %q, Content-Type %q", inv.headers["from"], inv.headers["content-type"])
	}
	info, err := session.ParseInfo([]byte(inv.body))
	if err != nil || !info.Video || info.CallingUser != alice {
		t.Fatalf("invitation info %+v %v", info, err)
	}
}
