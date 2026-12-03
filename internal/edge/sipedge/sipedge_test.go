// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package sipedge

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/routing"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

const (
	domain   = "ims.mnc001.mcc001.3gppnetwork.org"
	alice    = "sip:001010100007487@" + domain
	bob      = "sip:001010100007488@" + domain
	fireTeam = "sip:fire-team@" + domain
)

// startServer runs the real SIP edge on a free UDP port on 127.0.0.1 until the test ends, with real calls behind it:
// one group, fire-team, of alice and bob. It trusts 127.0.0.1, where the tests send from.
func startServer(t *testing.T) (string, *directory.Store) {
	return startServerTrusting(t, netip.MustParsePrefix("127.0.0.1/32"))
}

func startServerTrusting(t *testing.T, trusted ...netip.Prefix) (string, *directory.Store) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()

	users := directory.NewStore()
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob}}})
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	pool, err := relay.NewPool(loopback, 43000, 43999)
	if err != nil {
		t.Fatal(err)
	}
	calls := session.NewManager(session.Config{Address: loopback, Floor: arbiter.DefaultConfig()}, groups, users, pool)
	t.Cleanup(calls.Close)
	srv, err := New(Config{UserAgent: "TossiCore-MCX/test", Contact: "sip:mcptt@" + addr, Trusted: trusted},
		routing.NewTable(domain, "mcptt", "mcdata", "mcvideo"), users, calls)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready := make(sipgo.ListenReadyCtxValue, 1)
	go func() { _ = srv.Serve(context.WithValue(ctx, sipgo.ListenReadyCtxKey, ready), "udp", addr) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the SIP edge did not start listening")
	}
	return addr, users
}

// request builds a SIP request as the S-CSCF would send it; headers are extra lines ("Expires: 3600"). Its Via says
// VIA_ADDR: send puts the client socket's own address there, because a UDP answer goes to the Via (RFC 3261 §18.2.2).
func request(method, ruri, to string, headers ...string) string {
	n := rand.IntN(1 << 30)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", method, ruri)
	fmt.Fprintf(&b, "Via: SIP/2.0/UDP VIA_ADDR;branch=z9hG4bK-%d\r\n", n)
	b.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <sip:scscf.%s:6060>;tag=%d\r\n", domain, n)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Call-ID: test-%d@127.0.0.1\r\n", n)
	fmt.Fprintf(&b, "CSeq: 1 %s\r\n", method)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	return b.String()
}

// send sends one request over UDP and returns the answer's status line ("SIP/2.0 200 OK").
func send(t *testing.T, addr, msg string) string {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg = strings.Replace(msg, "VIA_ADDR", conn.LocalAddr().String(), 1)
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no answer to %s: %v", strings.SplitN(msg, " ", 2)[0], err)
	}
	return strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
}

func TestThirdPartyRegisterSignsInAndOut(t *testing.T) {
	addr, users := startServer(t)
	ruri := "sip:" + addr

	if got := send(t, addr, request("REGISTER", ruri, "<"+alice+">", "Expires: 3600")); got != "SIP/2.0 200 OK" {
		t.Fatalf("sign-in answered %q", got)
	}
	r, ok := users.Lookup(alice)
	if !ok || r.ExpiresAt.Sub(r.SignedInAt) != time.Hour {
		t.Fatalf("after sign-in: %+v, %v; want signed in for 1h", r, ok)
	}

	// the To header as phones write it: display name, upper-case domain, parameters
	upper := `"Alice" <sip:001010100007487@IMS.MNC001.mcc001.3gppnetwork.org>;tag=abc`
	if got := send(t, addr, request("REGISTER", ruri, upper, "Expires: 0")); got != "SIP/2.0 200 OK" {
		t.Fatalf("sign-out answered %q", got)
	}
	if users.IsSignedIn(alice) {
		t.Fatal("still signed in after Expires 0 (the same identity in another spelling)")
	}

	// a Contact expires parameter wins over the Expires header
	contact := "Contact: <sip:scscf." + domain + ":6060>;expires=600"
	send(t, addr, request("REGISTER", ruri, "<"+alice+">", contact, "Expires: 3600"))
	if r, _ := users.Lookup(alice); r.ExpiresAt.Sub(r.SignedInAt) != 10*time.Minute {
		t.Fatalf("Contact expires=600 gave %v", r.ExpiresAt.Sub(r.SignedInAt))
	}
}

func TestRegisterWithoutAUserIsRefused(t *testing.T) {
	addr, users := startServer(t)
	if got := send(t, addr, request("REGISTER", "sip:"+addr, "<sip:"+domain+">", "Expires: 3600")); got != "SIP/2.0 400 No user in To" {
		t.Fatalf("answered %q", got)
	}
	if n := users.Count(); n != 0 {
		t.Fatalf("%d signed in", n)
	}
}

func TestRequestsGoToTheirService(t *testing.T) {
	addr, _ := startServer(t)
	for _, c := range []struct{ method, ruri, want string }{
		{"OPTIONS", "sip:" + addr, "SIP/2.0 200 OK"},
		{"INVITE", "sip:mcptt@" + domain, "SIP/2.0 400 Body not readable"}, // a call join, but no SDP and MCPTT info
		{"SUBSCRIBE", "sip:mcptt@" + domain, "SIP/2.0 501 Not yet served"},
		{"MESSAGE", "sip:mcdata@" + domain, "SIP/2.0 501 Not yet served"},
		{"INVITE", alice, "SIP/2.0 404 Not a TossiCore MCX service"},
	} {
		if got := send(t, addr, request(c.method, c.ruri, "<"+c.ruri+">")); got != c.want {
			t.Errorf("%s %s answered %q, want %q", c.method, c.ruri, got, c.want)
		}
	}
}

// exchange sends one request and returns the final answer (1xx passed over): its status line, headers and body.
func exchange(t *testing.T, addr, msg string) (status, headers, body string) {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg = strings.Replace(msg, "VIA_ADDR", conn.LocalAddr().String(), 1)
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8192)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no final answer: %v", err)
		}
		head, body, _ := strings.Cut(string(buf[:n]), "\r\n\r\n")
		status, headers, _ := strings.Cut(head, "\r\n")
		if !strings.HasPrefix(status, "SIP/2.0 1") {
			return status, headers, body
		}
	}
}

// dialogRequest is a request inside a call: its own Call-ID and CSeq, from user, with a body if given.
func dialogRequest(method, ruri, callID string, cseq int, user string, contentType, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", method, ruri)
	fmt.Fprintf(&b, "Via: SIP/2.0/UDP VIA_ADDR;branch=z9hG4bK-%d\r\n", rand.IntN(1<<30))
	b.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <%s>;tag=from-%s\r\n", user, callID)
	fmt.Fprintf(&b, "To: <sip:mcptt@%s>\r\n", domain)
	fmt.Fprintf(&b, "Call-ID: %s\r\n", callID)
	fmt.Fprintf(&b, "CSeq: %d %s\r\n", cseq, method)
	fmt.Fprintf(&b, "Contact: <%s>\r\n", user)
	fmt.Fprintf(&b, "P-Asserted-Identity: \"Member\" <%s>, <tel:+491701234567>\r\n", user)
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	return b.String()
}

// joinBody is the two-part body of a chat group call INVITE: the SDP offer (PCMU, floor control) and the MCPTT info.
func joinBody(mediaPort, floorPort int, group string) (contentType, body string) {
	sdp := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 0\r\nm=application %d udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\n", mediaPort, floorPort)
	info := `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>` +
		`<session-type>chat</session-type><mcptt-request-uri type="Normal"><mcpttURI>` + group +
		`</mcpttURI></mcptt-request-uri></mcptt-Params></mcpttinfo>`
	body = "--b1\r\nContent-Type: application/sdp\r\n\r\n" + sdp +
		"\r\n--b1\r\nContent-Type: " + session.InfoContentType + "\r\n\r\n" + info + "\r\n--b1--\r\n"
	return "multipart/mixed;boundary=b1", body
}

func udpOn(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func readFloor(t *testing.T, c *net.UDPConn) arbiter.Message {
	t.Helper()
	buf := make([]byte, 1500)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no floor message: %v", err)
	}
	m, err := arbiter.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The whole SIP path of a chat group call: INVITE with SDP and MCPTT info, 200 OK with the SDP answer, floor control
// on the port it gave, BYE.
func TestInviteJoinsTheGroupCallAndByeLeaves(t *testing.T) {
	addr, users := startServer(t)
	users.Register(alice, time.Hour) // as the S-CSCF's third-party REGISTER does
	media, floor := udpOn(t), udpOn(t)
	ct, body := joinBody(media.LocalAddr().(*net.UDPAddr).Port, floor.LocalAddr().(*net.UDPAddr).Port, fireTeam)

	status, headers, sdp := exchange(t, addr, dialogRequest("INVITE", "sip:mcptt@"+domain, "call-1", 1, alice, ct, body))
	if status != "SIP/2.0 200 OK" {
		t.Fatalf("INVITE answered %q", status)
	}
	if !strings.Contains(headers, "Content-Type: application/sdp") || !strings.Contains(headers, "Contact: <sip:mcptt@"+addr+">") {
		t.Fatalf("200 OK headers:\n%s", headers)
	}
	answer, err := session.ParseOffer([]byte(sdp))
	if err != nil {
		t.Fatalf("SDP answer %q: %v", sdp, err)
	}
	if answer.Formats[0].Name != "PCMU/8000" || !answer.Floor.Queueing {
		t.Fatalf("SDP answer %+v", answer)
	}

	// the floor control port is live: alice hears the floor is idle; alone, she cannot take it
	if m := readFloor(t, floor); m.Subtype != arbiter.FloorIdle {
		t.Fatalf("first floor message %v", m.Subtype)
	}
	req := arbiter.Message{Subtype: arbiter.FloorRequest}.Marshal()
	if _, err := floor.WriteToUDP(req, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: answer.FloorPort}); err != nil {
		t.Fatal(err)
	}
	if m := readFloor(t, floor); m.Subtype != arbiter.FloorDeny || *m.RejectCause != arbiter.DenyOnlyOneParticipant {
		t.Fatalf("Floor Request answered %v %v", m.Subtype, m.RejectCause)
	}

	bye := dialogRequest("BYE", "sip:mcptt@"+addr, "call-1", 2, alice, "", "")
	if status, _, _ := exchange(t, addr, bye); status != "SIP/2.0 200 OK" {
		t.Fatalf("BYE answered %q", status)
	}
	if status, _, _ := exchange(t, addr, bye); status != "SIP/2.0 481 Call/Transaction Does Not Exist" {
		t.Fatalf("a second BYE answered %q", status)
	}
}

func TestInvitesThatAreRefused(t *testing.T) {
	addr, users := startServer(t)
	users.Register(alice, time.Hour)
	ct, body := joinBody(30000, 30002, fireTeam)
	_, otherGroup := joinBody(30000, 30002, "sip:medics@"+domain)
	sdpOnly := "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 30000 RTP/AVP 0\r\n"
	for _, c := range []struct {
		name, user, contentType, body, want string
	}{
		{"not signed in", bob, ct, body, "SIP/2.0 403 Not signed in to TossiCore MCX"},
		{"no such group", alice, ct, otherGroup, "SIP/2.0 404 No such group"},
		{"SDP only", alice, "application/sdp", sdpOnly, "SIP/2.0 400 Body not readable"},
		{"no audio", alice, ct, strings.Replace(body, "m=audio 30000 RTP/AVP 0", "m=audio 0 RTP/AVP 0", 1), "SIP/2.0 488 Not Acceptable Here"},
		{"info not XML", alice, ct, strings.Replace(body, "<?xml", "<<?xml", 1), "SIP/2.0 400 MCPTT info not readable"},
	} {
		inv := dialogRequest("INVITE", "sip:mcptt@"+domain, "refused-"+strings.ReplaceAll(c.name, " ", "-"), 1, c.user, c.contentType, c.body)
		if status, _, _ := exchange(t, addr, inv); status != c.want {
			t.Errorf("%s: %q, want %q", c.name, status, c.want)
		}
	}
}

func TestCallerIsTheAssertedIdentity(t *testing.T) {
	ct, body := joinBody(1, 2, fireTeam)
	msg := dialogRequest("INVITE", "sip:mcptt@"+domain, "c", 1, "sip:SomeoneElse@x", ct, body)
	msg = strings.Replace(msg, `"Member" <sip:SomeoneElse@x>`, `"Alice" <sip:001010100007487@IMS.mnc001.mcc001.3gppnetwork.org>`, 1)
	req := parseRequest(t, msg)
	if got := caller(req); got != alice {
		t.Fatalf("caller %q, want the P-Asserted-Identity %q", got, alice)
	}
	req.RemoveHeader("P-Asserted-Identity")
	if got := caller(req); got != "sip:SomeoneElse@x" {
		t.Fatalf("without P-Asserted-Identity: %q, want the From", got)
	}
}

func parseRequest(t *testing.T, msg string) *sip.Request {
	t.Helper()
	m, err := sip.ParseMessage([]byte(strings.Replace(msg, "VIA_ADDR", "127.0.0.1:5999", 1)))
	if err != nil {
		t.Fatal(err)
	}
	req, ok := m.(*sip.Request)
	if !ok {
		t.Fatalf("parsed as %T", m)
	}
	return req
}

// Only the IMS may say who a user is: from any other address, REGISTER and INVITE are refused; OPTIONS is answered.
func TestRequestsFromOutsideTheIMSAreRefused(t *testing.T) {
	addr, users := startServerTrusting(t, netip.MustParsePrefix("192.168.1.111/32"), netip.MustParsePrefix("10.0.0.0/8"))
	if got := send(t, addr, request("REGISTER", "sip:"+addr, "<"+alice+">", "Expires: 3600")); got != "SIP/2.0 403 Not from the IMS" {
		t.Fatalf("REGISTER from 127.0.0.1 answered %q", got)
	}
	if users.IsSignedIn(alice) {
		t.Fatal("signed in from outside the IMS")
	}
	ct, body := joinBody(30000, 30002, fireTeam)
	if got, _, _ := exchange(t, addr, dialogRequest("INVITE", "sip:mcptt@"+domain, "x", 1, alice, ct, body)); got != "SIP/2.0 403 Not from the IMS" {
		t.Fatalf("INVITE from 127.0.0.1 answered %q", got)
	}
	if got := send(t, addr, request("OPTIONS", "sip:"+addr, "<sip:"+addr+">")); got != "SIP/2.0 200 OK" {
		t.Fatalf("OPTIONS answered %q", got)
	}
}
