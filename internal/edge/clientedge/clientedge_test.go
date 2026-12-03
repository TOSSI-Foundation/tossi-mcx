// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
)

const (
	domain   = "ims.mnc001.mcc001.3gppnetwork.org"
	alice    = "sip:001010100007488@" + domain
	bob      = "sip:001010100007489@" + domain
	carol    = "sip:001010100007490@" + domain // not in the group
	fireTeam = "sip:fire-team@" + domain
	psiURI   = "sip:mcptt@" + domain
	scope    = "openid " + MCPTTScope
)

// fakeVerifier knows tokens by name.
type fakeVerifier struct {
	mu     sync.Mutex
	tokens map[string]Claims
}

func (v *fakeVerifier) Verify(tok string) (Claims, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, ok := v.tokens[tok]
	if !ok {
		return Claims{}, errors.New("unknown token")
	}
	return c, nil
}

func (v *fakeVerifier) add(tok, user string, life time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokens[tok] = Claims{MCPTTID: user, Scope: scope, Expiry: time.Now().Add(life)}
}

// fakeCalls records joins and leaves.
type fakeCalls struct {
	mu      sync.Mutex
	joins   []session.JoinRequest
	live    map[string]bool
	leaves  []string
	refusal error
}

func (c *fakeCalls) Join(r session.JoinRequest) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refusal != nil {
		return nil, c.refusal
	}
	c.joins = append(c.joins, r)
	c.live[r.Dialog] = true
	return []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=TossiCore MCX\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 41000 RTP/AVP 0\r\n"), nil
}

// Initiate is not used by these tests (calltypes_test.go runs the real Manager).
func (c *fakeCalls) Initiate(session.JoinRequest) (session.Initiated, error) {
	return session.Initiated{}, &session.Refusal{Code: 501, Reason: "not in this test"}
}

func (c *fakeCalls) Leave(d string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.leaves = append(c.leaves, d)
	ok := c.live[d]
	delete(c.live, d)
	return ok
}

func (c *fakeCalls) HungUp(d string) bool                           { return c.Leave(d) }
func (c *fakeCalls) NotTaken(string, string, bool)                  {}
func (c *fakeCalls) LateEntry(string, []string) []session.Initiated { return nil }
func (c *fakeCalls) EndEmergency(string)                            {}

func (c *fakeCalls) liveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.live)
}

func (c *fakeCalls) lastJoin() session.JoinRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.joins[len(c.joins)-1]
}

type env struct {
	addr  string
	roots *x509.CertPool
	v     *fakeVerifier
	calls *fakeCalls
	users *directory.Store
}

// start runs the client edge over real TLS on 127.0.0.1 with certificates made by tlscert, a fake verifier knowing
// tokens "alice", "bob" and "carol" (1 h), and fake calls. edit may change the configuration.
func start(t *testing.T, edit func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	if err := tlscert.Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := tlscert.ServerTLSConfig(filepath.Join(dir, tlscert.ServerCertFile), filepath.Join(dir, tlscert.ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pemCA, err := os.ReadFile(filepath.Join(dir, tlscert.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemCA)

	e := &env{roots: roots, v: &fakeVerifier{tokens: map[string]Claims{}}, calls: &fakeCalls{live: map[string]bool{}},
		users: directory.NewStore()}
	e.v.add("alice", alice, time.Hour)
	e.v.add("bob", bob, time.Hour)
	e.v.add("carol", carol, time.Hour)
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{TLS: tlsCfg, Domain: domain, PSI: "mcptt", UserAgent: "TossiCore-MCX/test"}
	if edit != nil {
		edit(&cfg)
	}
	srv, err := New(cfg, e.v, e.users, e.calls, groups)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = l.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not stop")
		}
	})
	return e
}

// client is one TLS flow to the edge.
type client struct {
	t    *testing.T
	conn *tls.Conn
	r    *bufio.Reader
}

func (e *env) dial(t *testing.T) *client {
	t.Helper()
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &client{t: t, conn: conn, r: bufio.NewReader(conn)}
}

type response struct {
	status  int
	headers map[string]string // lower-case name -> first value
	body    string
}

// request writes a request on the flow and reads its answer. headers are extra lines; body, when not "", goes with
// contentType.
func (c *client) request(method, ruri, callID string, headers []string, contentType, body string) response {
	c.t.Helper()
	n := rand.IntN(1 << 30)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", method, ruri)
	fmt.Fprintf(&b, "Via: SIP/2.0/TLS %s;branch=z9hG4bK-%d;rport\r\n", c.conn.LocalAddr(), n)
	b.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <%s>;tag=%d\r\n", alice, n)
	fmt.Fprintf(&b, "To: <%s>\r\n", ruri)
	fmt.Fprintf(&b, "Call-ID: %s\r\n", callID)
	fmt.Fprintf(&b, "CSeq: %d %s\r\n", n%1000+1, method)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	if _, err := c.conn.Write([]byte(b.String())); err != nil {
		c.t.Fatal(err)
	}
	return c.read(method)
}

func (c *client) read(what string) response {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("no answer to %s: %v", what, err)
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		c.t.Fatalf("answer to %s: status line %q", what, line)
	}
	res := response{headers: map[string]string{}}
	res.status, _ = strconv.Atoi(f[1])
	for {
		h, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("answer to %s: %v", what, err)
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		name, value, _ := strings.Cut(h, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if _, ok := res.headers[name]; !ok {
			res.headers[name] = strings.TrimSpace(value)
		}
	}
	if n, _ := strconv.Atoi(res.headers["content-length"]); n > 0 {
		body := make([]byte, n)
		if _, err := io.ReadFull(c.r, body); err != nil {
			c.t.Fatalf("answer to %s: body: %v", what, err)
		}
		res.body = string(body)
	}
	return res
}

// closed says whether the server closed the flow (a read ends with EOF or a reset, not a timeout).
func (c *client) closed(within time.Duration) bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(within))
	_, err := c.r.ReadByte()
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func contact(c *client) string {
	return "Contact: <sip:x@" + c.conn.LocalAddr().String() + ";transport=tls>"
}

func (c *client) register(token string, expires int) response {
	c.t.Helper()
	h := []string{contact(c), "Expires: " + strconv.Itoa(expires)}
	if token != "" {
		h = append(h, "Authorization: Bearer "+token)
	}
	return c.request("REGISTER", "sip:"+domain, "reg-"+c.conn.LocalAddr().String(), h, "", "")
}

// invite asks to join fire-team in a chat call. extra headers may try to spoof the caller.
func (c *client) invite(token, callID string, extra ...string) response {
	c.t.Helper()
	sdp := "v=0\r\no=- 1 1 IN IP4 10.9.9.9\r\ns=-\r\nc=IN IP4 10.9.9.9\r\nt=0 0\r\n" +
		"m=audio 50000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\nm=application 50002 udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\n"
	info := `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><session-type>chat</session-type>` +
		`<mcptt-request-uri type="Normal"><mcpttURI>` + fireTeam + `</mcpttURI></mcptt-request-uri>` +
		`<mcptt-calling-user-id type="Normal"><mcpttURI>` + bob + `</mcpttURI></mcptt-calling-user-id></mcptt-Params></mcpttinfo>`
	body := "--mcx\r\nContent-Type: application/sdp\r\n\r\n" + sdp +
		"\r\n--mcx\r\nContent-Type: " + session.InfoContentType + "\r\n\r\n" + info + "\r\n--mcx--\r\n"
	h := append([]string{contact(c)}, extra...)
	if token != "" {
		h = append(h, "Authorization: Bearer "+token)
	}
	return c.request("INVITE", psiURI, callID, h, "multipart/mixed;boundary=mcx", body)
}

func (c *client) bye(callID string) response {
	c.t.Helper()
	return c.request("BYE", "sip:mcptt@"+c.conn.RemoteAddr().String(), callID, nil, "", "")
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUnauthorisedRequestsGet401(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)

	res := c.register("", 600)
	if res.status != 401 || res.headers["www-authenticate"] != `Bearer realm="tossi-mcx"` {
		t.Fatalf("REGISTER without a token: %d %q", res.status, res.headers["www-authenticate"])
	}
	res = c.register("forged", 600)
	if res.status != 401 || res.headers["www-authenticate"] != `Bearer realm="tossi-mcx", error="invalid_token"` {
		t.Fatalf("REGISTER with a bad token: %d %q", res.status, res.headers["www-authenticate"])
	}
	res = c.request("REGISTER", "sip:"+domain, "x1", []string{contact(c), "Authorization: Digest username=\"alice\""}, "", "")
	if res.status != 401 || !strings.Contains(res.headers["www-authenticate"], "invalid_token") {
		t.Fatalf("REGISTER with Digest: %d %q", res.status, res.headers["www-authenticate"])
	}
	if res := c.invite("", "call-1"); res.status != 401 {
		t.Fatalf("INVITE without a token: %d", res.status)
	}
	e.v.mu.Lock()
	e.v.tokens["noscope"] = Claims{MCPTTID: alice, Scope: "openid", Expiry: time.Now().Add(time.Hour)}
	e.v.tokens["expired"] = Claims{MCPTTID: alice, Scope: scope, Expiry: time.Now().Add(-time.Second)}
	e.v.mu.Unlock()
	if res := c.register("noscope", 600); res.status != 403 || !strings.Contains(res.headers["www-authenticate"], "insufficient_scope") {
		t.Fatalf("REGISTER with a token not for MCPTT: %d %q", res.status, res.headers["www-authenticate"])
	}
	if res := c.register("expired", 600); res.status != 401 {
		t.Fatalf("REGISTER with an expired token: %d", res.status)
	}
	if e.users.IsSignedIn(alice) || e.calls.liveCount() != 0 {
		t.Fatal("something was let in")
	}
}

func TestRegisterBindsTheTokensUser(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)
	// To names bob, the token alice: alice is registered
	res := c.request("REGISTER", "sip:"+domain, "reg-1",
		[]string{contact(c) + ";+sip.instance=\"<urn:uuid:00000000-0000-0000-0000-000000000001>\";reg-id=1",
			"Expires: 7200", "Authorization: Bearer alice", "To-Ignored: x"}, "", "")
	if res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	exp, _ := strconv.Atoi(res.headers["expires"])
	if exp < 3590 || exp > 3600 {
		t.Errorf("Expires %q, want the 1 h maximum", res.headers["expires"])
	}
	if res.headers["flow-timer"] != "120" || res.headers["require"] != "outbound" {
		t.Errorf("Flow-Timer %q Require %q", res.headers["flow-timer"], res.headers["require"])
	}
	if !strings.Contains(res.headers["contact"], "expires=") {
		t.Errorf("Contact %q has no expires", res.headers["contact"])
	}
	if !e.users.IsSignedIn(alice) || e.users.IsSignedIn(bob) {
		t.Fatal("alice not signed in, or bob signed in")
	}
	// renewal with a shorter Expires
	if res := c.register("alice", 300); res.status != 200 || res.headers["expires"] != "300" {
		t.Fatalf("renewal: %d Expires %q", res.status, res.headers["expires"])
	}
	// the same flow cannot register another user
	if res := c.register("bob", 300); res.status != 403 {
		t.Fatalf("second user on the flow: %d", res.status)
	}
}

func TestInviteFromAnotherFlowRefused(t *testing.T) {
	e := start(t, nil)
	a := e.dial(t)
	if res := a.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	b := e.dial(t) // alice's token, stolen and replayed from another connection
	if res := b.invite("alice", "call-1"); res.status != 403 {
		t.Fatalf("INVITE from an unregistered flow: %d", res.status)
	}
	if res := a.invite("alice", "call-1"); res.status != 200 || !strings.Contains(res.body, "m=audio") {
		t.Fatalf("INVITE from the registered flow: %d", res.status)
	}
}

func TestCallerIsTheTokensUser(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)
	if res := c.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	res := c.invite("alice", "call-1", "P-Asserted-Identity: <"+bob+">", "P-Preferred-Identity: <"+bob+">")
	if res.status != 200 {
		t.Fatalf("INVITE: %d", res.status)
	}
	j := e.calls.lastJoin()
	if j.User != alice || j.Info.CallingUser != alice {
		t.Fatalf("join as %q (calling user %q), want alice", j.User, j.Info.CallingUser)
	}
	if j.Offer.IP.String() != "127.0.0.1" {
		t.Fatalf("media expected from %s, want the flow's 127.0.0.1 (not the SDP's 10.9.9.9)", j.Offer.IP)
	}
	if j.Info.RequestURI != fireTeam || !strings.HasSuffix(j.Dialog, ":call-1") {
		t.Fatalf("join %+v", j)
	}
	if !strings.Contains(res.headers["contact"], "transport=tls") || res.headers["content-type"] != "application/sdp" {
		t.Fatalf("answer headers %v", res.headers)
	}

	// carol is registered but not in the group
	k := e.dial(t)
	k.register("carol", 600)
	if res := k.invite("carol", "call-9"); res.status != 403 {
		t.Fatalf("non-member INVITE: %d", res.status)
	}
	// an INVITE to something else than the MCPTT PSI
	res = c.request("INVITE", "sip:mcdata@"+domain, "call-3", []string{contact(c), "Authorization: Bearer alice"}, "", "")
	if res.status != 404 {
		t.Fatalf("INVITE to another URI: %d", res.status)
	}
	// a session-layer refusal keeps its status
	e.calls.mu.Lock()
	e.calls.refusal = &session.Refusal{Code: 488, Reason: "No floor control stream offered"}
	e.calls.mu.Unlock()
	if res := c.invite("alice", "call-4"); res.status != 488 {
		t.Fatalf("refused join: %d", res.status)
	}
}

func TestExpiresZeroUnregisters(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)
	c.register("alice", 600)
	if res := c.invite("alice", "call-1"); res.status != 200 {
		t.Fatalf("INVITE: %d", res.status)
	}
	if res := c.register("alice", 0); res.status != 200 || res.headers["expires"] != "0" {
		t.Fatalf("Expires 0: %d %q", res.status, res.headers["expires"])
	}
	if e.users.IsSignedIn(alice) {
		t.Fatal("still signed in")
	}
	if e.calls.liveCount() != 0 {
		t.Fatal("the call on the registration was not ended")
	}
	if res := c.invite("alice", "call-2"); res.status != 403 {
		t.Fatalf("INVITE after unregistering: %d", res.status)
	}
}

func TestTokenExpiryEndsTheBinding(t *testing.T) {
	e := start(t, nil)
	e.v.add("short", alice, 1500*time.Millisecond)
	c := e.dial(t)
	res := c.register("short", 3600)
	if res.status != 200 || res.headers["expires"] != "1" {
		t.Fatalf("REGISTER: %d Expires %q, want 1 (the token's end)", res.status, res.headers["expires"])
	}
	if res := c.invite("short", "call-1"); res.status != 200 {
		t.Fatalf("INVITE: %d", res.status)
	}
	eventually(t, "the binding ends with the token", func() bool { return !e.users.IsSignedIn(alice) && e.calls.liveCount() == 0 })
	if res := c.invite("alice", "call-2"); res.status != 403 {
		t.Fatalf("INVITE after the binding ended: %d", res.status)
	}
	// re-registering with a fresh token on the same flow works
	if res := c.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER with a new token: %d", res.status)
	}
}

func TestByeFromAnotherFlowRefused(t *testing.T) {
	e := start(t, nil)
	a, b := e.dial(t), e.dial(t)
	a.register("alice", 600)
	b.register("bob", 600)
	if res := a.invite("alice", "call-1"); res.status != 200 {
		t.Fatalf("INVITE: %d", res.status)
	}
	if res := b.bye("call-1"); res.status != 481 {
		t.Fatalf("BYE of alice's call from bob's flow: %d", res.status)
	}
	if e.calls.liveCount() != 1 {
		t.Fatal("alice's call ended by another flow")
	}
	if res := a.bye("call-1"); res.status != 200 {
		t.Fatalf("BYE from the call's own flow: %d", res.status)
	}
	if e.calls.liveCount() != 0 {
		t.Fatal("call not left")
	}
	if res := a.bye("call-1"); res.status != 481 {
		t.Fatalf("second BYE: %d", res.status)
	}
}

func TestKeepaliveOptionsAndOtherMethods(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)
	if _, err := c.conn.Write([]byte("\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	pong := make([]byte, 2)
	if _, err := io.ReadFull(c.r, pong); err != nil || string(pong) != "\r\n" {
		t.Fatalf("keep-alive answered %q, %v", pong, err)
	}
	if res := c.request("OPTIONS", "sip:"+domain, "o-1", nil, "", ""); res.status != 200 || !strings.Contains(res.headers["allow"], "INVITE") {
		t.Fatalf("OPTIONS: %d %q", res.status, res.headers["allow"])
	}
	if res := c.request("SUBSCRIBE", psiURI, "m-1", []string{"Authorization: Bearer alice"}, "text/plain", "hi"); res.status != 405 {
		t.Fatalf("SUBSCRIBE: %d", res.status)
	}
}

func TestClosingTheFlowEndsTheBinding(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)
	c.register("alice", 600)
	if res := c.invite("alice", "call-1"); res.status != 200 {
		t.Fatalf("INVITE: %d", res.status)
	}
	c.conn.Close()
	eventually(t, "the binding ends with its flow", func() bool { return !e.users.IsSignedIn(alice) && e.calls.liveCount() == 0 })
}

func TestANewFlowReplacesTheOld(t *testing.T) {
	e := start(t, nil)
	old := e.dial(t)
	old.register("alice", 600)
	if res := old.invite("alice", "call-1"); res.status != 200 {
		t.Fatalf("INVITE: %d", res.status)
	}
	fresh := e.dial(t) // the phone reconnected
	if res := fresh.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER on the new flow: %d", res.status)
	}
	if !old.closed(3 * time.Second) {
		t.Fatal("the old flow was not closed")
	}
	eventually(t, "the old flow's call ends", func() bool { return e.calls.liveCount() == 0 })
	if !e.users.IsSignedIn(alice) {
		t.Fatal("alice signed out by the old flow's close")
	}
	if res := fresh.invite("alice", "call-2"); res.status != 200 {
		t.Fatalf("INVITE on the new flow: %d", res.status)
	}
}

func TestLimits(t *testing.T) {
	e := start(t, func(c *Config) {
		c.MaxBindings = 1
		c.MaxMessageBytes = 4096
		c.RegisterWithin = 500 * time.Millisecond
	})
	a := e.dial(t)
	if res := a.register("alice", 600); res.status != 200 {
		t.Fatalf("first REGISTER: %d", res.status)
	}
	b := e.dial(t)
	if res := b.register("bob", 600); res.status != 503 || res.headers["retry-after"] == "" {
		t.Fatalf("REGISTER beyond MaxBindings: %d", res.status)
	}
	// b never registered: closed after RegisterWithin
	if !b.closed(3 * time.Second) {
		t.Fatal("an unregistered flow was kept open")
	}
	// a message over MaxMessageBytes closes the flow
	big := e.dial(t)
	msg := "OPTIONS sip:" + domain + " SIP/2.0\r\nVia: SIP/2.0/TLS 127.0.0.1:1;branch=z9hG4bK-big\r\nCall-ID: big\r\nCSeq: 1 OPTIONS\r\n" +
		"From: <" + alice + ">;tag=1\r\nTo: <" + alice + ">\r\nContent-Type: text/plain\r\nContent-Length: 8000\r\n\r\n" + strings.Repeat("x", 8000)
	if _, err := big.conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	if !big.closed(3 * time.Second) {
		t.Fatal("an oversized message did not close the flow")
	}
	// the registered flow is untouched
	if res := a.request("OPTIONS", "sip:"+domain, "o-2", nil, "", ""); res.status != 200 {
		t.Fatalf("OPTIONS on the registered flow: %d", res.status)
	}
}

func TestRepeatedBadTokensCloseTheFlow(t *testing.T) {
	e := start(t, nil)
	c := e.dial(t)
	for i := 0; i < maxAuthFailures; i++ {
		if res := c.register("forged-"+strconv.Itoa(i), 600); res.status != 401 {
			t.Fatalf("bad token %d: %d", i, res.status)
		}
	}
	if !c.closed(3 * time.Second) {
		t.Fatal("the flow stayed open after repeated bad tokens")
	}
}

func TestTLS12Refused(t *testing.T) {
	e := start(t, nil)
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.roots, ServerName: "127.0.0.1", MaxVersion: tls.VersionTLS12})
	if err == nil {
		// the handshake error may surface on the first read
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	if err == nil {
		t.Fatal("a TLS 1.2 client was served")
	}
}

// The same user also signed in through the IMS (third-party REGISTER): the app's sign-out, its flow closing and its
// registration's end never end the IMS-side sign-in.
func TestClientSignOutLeavesTheIMSSignIn(t *testing.T) {
	e := start(t, nil)
	e.users.Register(alice, time.Hour) // as the IMS edge does
	c := e.dial(t)
	if res := c.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	if !e.users.SignedInFrom(directory.FromClient, alice) {
		t.Fatal("the client registration did not sign in from the client")
	}
	if res := c.register("alice", 0); res.status != 200 {
		t.Fatalf("Expires 0: %d", res.status)
	}
	if !e.users.SignedInFrom(directory.FromIMS, alice) || e.users.SignedInFrom(directory.FromClient, alice) {
		t.Fatal("the client sign-out touched the IMS sign-in, or left the client one")
	}
	c2 := e.dial(t)
	if res := c2.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER again: %d", res.status)
	}
	c2.conn.Close()
	eventually(t, "the client sign-in ends with its flow", func() bool { return !e.users.SignedInFrom(directory.FromClient, alice) })
	if !e.users.SignedInFrom(directory.FromIMS, alice) {
		t.Fatal("closing the client flow ended the IMS sign-in")
	}
}
