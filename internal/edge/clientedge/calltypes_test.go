// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
)

// realEnv is the edge on the real session.Manager (its BYE hook wired as in main), over TLS on 127.0.0.1.
func realEnv(t *testing.T, floor arbiter.Config) (*env, *session.Manager) {
	t.Helper()
	return realEnvWith(t, floor, true) // these tests are about signalling: their offers are in the clear
}

func realEnvWith(t *testing.T, floor arbiter.Config, allowClear bool) (*env, *session.Manager) {
	t.Helper()
	return realEnvOpts(t, floor, allowClear, nil)
}

// realEnvOpts is realEnvWith with setup run on the edge before it serves (MCData on, other tokens).
func realEnvOpts(t *testing.T, floor arbiter.Config, allowClear bool, setup func(*Server, *fakeVerifier, *directory.Groups)) (*env, *session.Manager) {
	t.Helper()
	dir := t.TempDir()
	if err := tlscert.Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := tlscert.ServerTLSConfig(filepath.Join(dir, tlscert.ServerCertFile), filepath.Join(dir, tlscert.ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pemCA, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemCA)
	users := directory.NewStore()
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob, carol}}})
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	pool, err := relay.NewPool(loopback, 41100, 41199)
	if err != nil {
		t.Fatal(err)
	}
	aff := directory.NewAffiliations()
	calls := session.NewManager(session.Config{Address: loopback, Floor: floor, Listens: aff.Listens}, groups, users, pool)
	t.Cleanup(calls.Close)
	v := &fakeVerifier{tokens: map[string]Claims{}}
	v.add("alice", alice, time.Hour)
	v.add("bob", bob, time.Hour)
	v.add("carol", carol, time.Hour)
	srv, err := New(Config{TLS: tlsCfg, Domain: domain, PSI: "mcptt", DataPSI: "mcdata", VideoPSI: "mcvideo", Affiliations: aff,
		AllowClearMedia: allowClear}, v, users, calls, groups)
	if err != nil {
		t.Fatal(err)
	}
	calls.SetOnRemoved(srv.Removed)
	if setup != nil {
		setup(srv, v, groups)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, l) }()
	t.Cleanup(func() { cancel(); <-done })
	return &env{addr: l.Addr().String(), roots: roots}, calls
}

// incoming is a request the edge sent to a client.
type incoming struct {
	method, uri string
	headers     map[string]string
	via         string
	body        string
}

// readRequest reads the next request the edge sends on the flow.
func (c *client) readRequest(want string) incoming {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var line string
	for line == "" || line == "\r\n" { // keep-alive CRLFs are skipped
		var err error
		if line, err = c.r.ReadString('\n'); err != nil {
			c.t.Fatalf("no %s from the edge: %v", want, err)
		}
	}
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != want {
		c.t.Fatalf("got %q, want a %s request", strings.TrimSpace(line), want)
	}
	in := incoming{method: f[0], uri: f[1], headers: map[string]string{}}
	for {
		h, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatal(err)
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		name, value, _ := strings.Cut(h, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "via" || name == "v" {
			in.via = strings.TrimSpace(value)
		}
		if _, ok := in.headers[name]; !ok {
			in.headers[name] = strings.TrimSpace(value)
		}
	}
	if n, _ := strconv.Atoi(in.headers["content-length"]); n > 0 {
		b := make([]byte, n)
		if _, err := io.ReadFull(c.r, b); err != nil {
			c.t.Fatal(err)
		}
		in.body = string(b)
	}
	return in
}

// reply answers a request of the edge's; a 200 to an INVITE carries this client's SDP offer.
func (c *client) reply(in incoming, status int, contentType, body string) {
	c.t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "SIP/2.0 %d OK\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=client-tag\r\nCall-ID: %s\r\nCSeq: %s\r\n%s\r\n",
		status, in.via, in.headers["from"], in.headers["to"], in.headers["call-id"], in.headers["cseq"], contact(c))
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	if _, err := c.conn.Write([]byte(b.String())); err != nil {
		c.t.Fatal(err)
	}
}

const clientOffer = "v=0\r\no=- 1 1 IN IP4 10.9.9.9\r\ns=-\r\nc=IN IP4 10.9.9.9\r\nt=0 0\r\n" +
	"m=audio 51000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\nm=application 51002 udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\n"

// initiate sends a call-starting INVITE (session type and flags in the MCPTT info) for target.
func (c *client) initiate(token, callID, sessionType, target string, flags ...string) response {
	c.t.Helper()
	info := `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><session-type>` + sessionType +
		`</session-type><mcptt-request-uri type="Normal"><mcpttURI>` + target + `</mcpttURI></mcptt-request-uri>` +
		strings.Join(flags, "") + `</mcptt-Params></mcpttinfo>`
	body := "--mcx\r\nContent-Type: application/sdp\r\n\r\n" + clientOffer +
		"\r\n--mcx\r\nContent-Type: " + session.InfoContentType + "\r\n\r\n" + info + "\r\n--mcx--\r\n"
	return c.request("INVITE", psiURI, callID, []string{contact(c), "Authorization: Bearer " + token},
		"multipart/mixed;boundary=mcx", body)
}

func registered(t *testing.T, e *env, token string) *client {
	t.Helper()
	c := e.dial(t)
	if res := c.register(token, 600); res.status != 200 {
		t.Fatalf("%s REGISTER: %d", token, res.status)
	}
	return c
}

// A pre-arranged group call over the wire: the initiator's 200 OK names the edge's side of the dialog; the edge
// INVITEs the other member over that member's own flow with the call's MCPTT info and no SDP (delayed offer); the
// member's 200 OK carries its offer, and the edge's ACK the answer.
func TestAPrearrangedCallInvitesTheMembersOverTheirFlows(t *testing.T) {
	e, calls := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")

	res := a.initiate("alice", "pa-1", "prearranged", fireTeam, "<emergency-ind>true</emergency-ind>")
	if res.status != 200 || !strings.Contains(res.headers["to"], "tag=") || !strings.Contains(res.body, "m=application ") {
		t.Fatalf("initiator: %d to=%q\n%s", res.status, res.headers["to"], res.body)
	}

	inv := b.readRequest("INVITE")
	if !strings.Contains(inv.uri, b.conn.LocalAddr().String()) {
		t.Fatalf("INVITE Request-URI %q: want bob's Contact", inv.uri)
	}
	if !strings.HasPrefix(inv.headers["content-type"], session.InfoContentType) || strings.Contains(inv.body, "m=audio") {
		t.Fatalf("INVITE body %q (%s): want the MCPTT info and no SDP", inv.body, inv.headers["content-type"])
	}
	info, err := session.ParseInfo([]byte(inv.body))
	if err != nil || info.CallingUser != alice || info.RequestURI != fireTeam || !info.Emergency || info.SessionType != "prearranged" {
		t.Fatalf("invitation info %+v %v", info, err)
	}
	b.reply(inv, 200, "application/sdp", clientOffer)
	ack := b.readRequest("ACK")
	if !strings.Contains(ack.body, "c=IN IP4 127.0.0.1") || !strings.Contains(ack.body, "m=application ") {
		t.Fatalf("ACK body: want the SDP answer\n%s", ack.body)
	}
	eventually(t, "both members in the call", func() bool { n, m := calls.Stats(); return n == 1 && m == 2 })
}

// A call that ends by itself (a broadcast once its initiator stops; here, the private call whose caller hangs up)
// sends the remaining member a BYE over its flow.
func TestThePrivateCallEndsWithABYEToTheOtherParty(t *testing.T) {
	e, calls := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")
	if res := a.initiate("alice", "pc-1", "private", bob); res.status != 200 {
		t.Fatalf("private INVITE: %d %s", res.status, res.body)
	}
	inv := b.readRequest("INVITE")
	if info, _ := session.ParseInfo([]byte(inv.body)); info.SessionType != "private" || info.RequestURI != bob {
		t.Fatalf("private invitation %+v", info)
	}
	b.reply(inv, 200, "application/sdp", clientOffer)
	b.readRequest("ACK")
	eventually(t, "both in the private call", func() bool { _, m := calls.Stats(); return m == 2 })

	if res := a.bye("pc-1"); res.status != 200 {
		t.Fatalf("caller BYE: %d", res.status)
	}
	bye := b.readRequest("BYE")
	if bye.headers["call-id"] != inv.headers["call-id"] || !strings.Contains(bye.headers["to"], "tag=client-tag") {
		t.Fatalf("BYE not in the invited dialog: %+v", bye.headers)
	}
	b.reply(bye, 200, "", "")
	eventually(t, "the call gone", func() bool { n, _ := calls.Stats(); return n == 0 })
}

// An emergency alert from one member reaches the group's other members on the edge, with the sender as the token
// says, whatever the body claims.
func TestAnEmergencyAlertReachesTheOtherMembers(t *testing.T) {
	e, _ := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")
	c := registered(t, e, "carol")
	alertBody := func(ind string) string {
		return `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>` +
			`<mcptt-request-uri type="Normal"><mcpttURI>` + fireTeam + `</mcpttURI></mcptt-request-uri>` +
			`<mcptt-calling-user-id type="Normal"><mcpttURI>` + carol + `</mcpttURI></mcptt-calling-user-id>` +
			`<alert-ind>` + ind + `</alert-ind></mcptt-Params></mcpttinfo>`
	}
	if res := a.request("MESSAGE", psiURI, "al-1", []string{"Authorization: Bearer alice"}, session.InfoContentType, alertBody("true")); res.status != 200 {
		t.Fatalf("alert MESSAGE: %d", res.status)
	}
	for _, who := range []*client{b, c} {
		m := who.readRequest("MESSAGE")
		info, err := session.ParseInfo([]byte(m.body))
		if err != nil || !info.Alert || info.CallingUser != alice || info.RequestURI != fireTeam {
			t.Fatalf("alert as received: %+v %v (the sender must be alice, not the body's carol)", info, err)
		}
		who.reply(m, 200, "", "")
	}
	if res := a.request("MESSAGE", psiURI, "al-2", []string{"Authorization: Bearer alice"}, session.InfoContentType, alertBody("false")); res.status != 200 {
		t.Fatalf("cancel MESSAGE: %d", res.status)
	}
	if info, _ := session.ParseInfo([]byte(b.readRequest("MESSAGE").body)); !info.AlertCancel {
		t.Fatalf("cancel as received: %+v", info)
	}
	// not a member of any group named: refused
	if res := a.request("MESSAGE", psiURI, "al-3", []string{"Authorization: Bearer alice"}, "text/plain", "hello"); res.status != 400 {
		t.Fatalf("a plain MESSAGE: %d, want 400", res.status)
	}
}

// An emergency alert raised while a member is not signed in reaches them when they sign in (a phone that was off is
// not left out); one cancelled meanwhile does not.
func TestAnAlertInForceReachesAMemberWhoSignsInLater(t *testing.T) {
	e, _ := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	alertBody := func(ind string) string {
		return `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>` +
			`<mcptt-request-uri type="Normal"><mcpttURI>` + fireTeam + `</mcpttURI></mcptt-request-uri>` +
			`<alert-ind>` + ind + `</alert-ind></mcptt-Params></mcpttinfo>`
	}
	if res := a.request("MESSAGE", psiURI, "al-1", []string{"Authorization: Bearer alice"}, session.InfoContentType, alertBody("true")); res.status != 200 {
		t.Fatalf("alert MESSAGE: %d", res.status)
	}
	b := registered(t, e, "bob") // signs in after the alert
	m := b.readRequest("MESSAGE")
	info, err := session.ParseInfo([]byte(m.body))
	if err != nil || !info.Alert || info.CallingUser != alice || info.RequestURI != fireTeam {
		t.Fatalf("alert handed at sign-in: %+v %v", info, err)
	}
	b.reply(m, 200, "", "")
	if res := a.request("MESSAGE", psiURI, "al-2", []string{"Authorization: Bearer alice"}, session.InfoContentType, alertBody("false")); res.status != 200 {
		t.Fatalf("cancel MESSAGE: %d", res.status)
	}
	b.reply(b.readRequest("MESSAGE"), 200, "", "") // the cancel, to bob who is signed in now
	c := registered(t, e, "carol")                 // signs in after the cancel: nothing to hand her
	if !c.silent(700 * time.Millisecond) {
		t.Fatal("a cancelled alert was handed to a member signing in")
	}
}

// silent says whether nothing but keep-alives came from the edge for d.
func (c *client) silent(d time.Duration) bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(d))
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return true // the deadline passed with nothing read
		}
		if line != "\r\n" && line != "\n" {
			return false
		}
	}
}

// The raiser of an emergency gets it back when they sign in again (a phone restarted, the app cleared), so they can
// still end it; once ended, nobody gets it any more.
func TestTheRaiserGetsTheirOwnEmergencyBackAtSignIn(t *testing.T) {
	e, _ := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	body := func(ind string) string {
		return `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>` +
			`<mcptt-request-uri type="Normal"><mcpttURI>` + fireTeam + `</mcpttURI></mcptt-request-uri>` +
			`<alert-ind>` + ind + `</alert-ind></mcptt-Params></mcpttinfo>`
	}
	if res := a.request("MESSAGE", psiURI, "al-1", []string{"Authorization: Bearer alice"}, session.InfoContentType, body("true")); res.status != 200 {
		t.Fatalf("alert: %d", res.status)
	}
	a2 := registered(t, e, "alice") // the same user again (the app restarted)
	m := a2.readRequest("MESSAGE")
	info, err := session.ParseInfo([]byte(m.body))
	if err != nil || !info.Alert || info.CallingUser != alice {
		t.Fatalf("own alert at sign-in: %+v %v", info, err)
	}
	a2.reply(m, 200, "", "")
	if res := a2.request("MESSAGE", psiURI, "al-2", []string{"Authorization: Bearer alice"}, session.InfoContentType, body("false")); res.status != 200 {
		t.Fatalf("cancel: %d", res.status)
	}
	if a3 := registered(t, e, "alice"); !a3.silent(700 * time.Millisecond) {
		t.Fatal("an ended emergency was handed back")
	}
}

// affiliation decides who a group call invites: bob listens to no group now; carol never said, so she is invited.
func TestAGroupCallInvitesOnlyThoseWhoListen(t *testing.T) {
	e, _ := realEnv(t, arbiter.DefaultConfig())
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")
	c := registered(t, e, "carol")
	pidf := `<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" entity="` + bob + `"><tuple id="t1">` +
		`<status><basic>open</basic></status><p:affiliation xmlns:p="urn:3gpp:ns:mcpttPresInfo:1.0" group="sip:other@` + domain +
		`" status="affiliated"/></tuple></presence>`
	res := b.request("PUBLISH", psiURI, "pub-1", []string{"Authorization: Bearer bob", "Event: presence", "Expires: 600"},
		"application/pidf+xml", pidf)
	if res.status != 200 || res.headers["sip-etag"] == "" {
		t.Fatalf("PUBLISH: %d %v", res.status, res.headers)
	}
	if res := a.initiate("alice", "pa-aff", "prearranged", fireTeam); res.status != 200 {
		t.Fatalf("initiate: %d", res.status)
	}
	inv := c.readRequest("INVITE") // carol: invited
	c.reply(inv, 200, "application/sdp", clientOffer)
	c.readRequest("ACK")
	if b.closed(300 * time.Millisecond) {
		t.Fatal("bob's flow closed")
	}
	_ = b.conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if line, err := b.r.ReadString('\n'); err == nil && strings.HasPrefix(line, "INVITE") {
		t.Fatalf("bob, who listens to no group of the call, was invited: %q", line)
	}
}

// By default an app must send SRTP keys: an offer in the clear is refused.
func TestAClearOfferIsRefusedWhereSRTPIsRequired(t *testing.T) {
	e, calls := realEnvWith(t, arbiter.DefaultConfig(), false)
	a := registered(t, e, "alice")
	if res := a.initiate("alice", "clear-1", "prearranged", fireTeam); res.status != 488 {
		t.Fatalf("clear offer: %d, want 488", res.status)
	}
	if n, _ := calls.Stats(); n != 0 {
		t.Fatal("a call started from a refused offer")
	}
}
