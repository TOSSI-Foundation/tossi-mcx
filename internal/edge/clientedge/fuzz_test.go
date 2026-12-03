// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"testing"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/emiago/sipgo/sip"
)

// FuzzInviteBody: no INVITE body or Content-Type panics the edge's body split, the SDP offer parser or the MCPTT info
// parser.
func FuzzInviteBody(f *testing.F) {
	sdp := "v=0\r\no=- 1 1 IN IP4 10.9.9.9\r\ns=-\r\nc=IN IP4 10.9.9.9\r\nt=0 0\r\n" +
		"m=audio 50000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\nm=application 50002 udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\n"
	info := `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><session-type>chat</session-type>` +
		`<mcptt-request-uri type="Normal"><mcpttURI>` + fireTeam + `</mcpttURI></mcptt-request-uri></mcptt-Params></mcpttinfo>`
	body := "--mcx\r\nContent-Type: application/sdp\r\n\r\n" + sdp +
		"\r\n--mcx\r\nContent-Type: " + session.InfoContentType + "\r\n\r\n" + info + "\r\n--mcx--\r\n"
	f.Add("multipart/mixed;boundary=mcx", body)
	f.Add("multipart/mixed;boundary=", body)
	f.Add("multipart/mixed;boundary=mcx", "--mcx\r\n\r\n--mcx--")
	f.Add("application/sdp", sdp)
	f.Fuzz(func(t *testing.T, ct, b string) {
		req := sip.NewRequest(sip.INVITE, sip.Uri{Scheme: "sip", User: "mcptt", Host: domain})
		req.AppendHeader(sip.NewHeader("Content-Type", ct))
		req.SetBody([]byte(b))
		s, i, err := splitBody(req)
		if err != nil {
			return
		}
		if o, err := session.ParseOffer(s); err == nil && !o.IP.IsValid() {
			t.Fatal("an offer without an address was taken")
		}
		_, _ = session.ParseInfo(i)
	})
}

// FuzzBearerToken: the Authorization header is read without panics, and a token handed on has no space, tab or comma
// and fits maxTokenLen.
func FuzzBearerToken(f *testing.F) {
	f.Add("Bearer abc.def.ghi")
	f.Add("bearer   x")
	f.Add("Bearer a b")
	f.Add("Digest username=x")
	f.Fuzz(func(t *testing.T, v string) {
		req := sip.NewRequest(sip.REGISTER, sip.Uri{Scheme: "sip", Host: domain})
		req.AppendHeader(sip.NewHeader("Authorization", v))
		tok, _ := bearerToken(req)
		if len(tok) > maxTokenLen {
			t.Fatalf("a %d-byte token handed on", len(tok))
		}
		for _, c := range tok {
			if c == ' ' || c == '\t' || c == ',' {
				t.Fatalf("token %q handed on", tok)
			}
		}
	})
}
