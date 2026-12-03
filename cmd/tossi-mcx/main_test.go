// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pion/srtp/v3"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/factory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
)

const (
	domain      = "ims.mnc001.mcc001.3gppnetwork.org"
	user88      = "sip:001010100007488@" + domain
	user89      = "sip:001010100007489@" + domain
	fireTeam    = "sip:fire-team@" + domain
	clientID    = "tossi-mcx-android"
	redirectURI = "org.tossi.mcx:/oauth2redirect"
	scope       = "openid 3gpp:mcptt:ptt_server"
)

// freePort is a port free on 127.0.0.1 for network ("tcp" or "udp") a moment ago.
func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "udp":
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	default:
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
}

func randomPassword(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// instance is a TossiCore MCX run by run() on 127.0.0.1, configured through factory.Load like the real one.
type instance struct {
	roots              *x509.CertPool
	issuer             string
	idmsAddr, sipsAddr string
	passwords          map[string]string // username -> password
}

func startInstance(t *testing.T) *instance {
	t.Helper()
	dir := t.TempDir()
	if err := tlscert.Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	pemCA, err := os.ReadFile(filepath.Join(dir, tlscert.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	in := &instance{roots: x509.NewCertPool(), passwords: map[string]string{}}
	in.roots.AppendCertsFromPEM(pemCA)

	var usersYAML strings.Builder
	usersYAML.WriteString("users:\n")
	for name, id := range map[string]string{"mcx88": user88, "mcx89": user89} {
		pw := randomPassword(t)
		hash, err := idms.HashPassword(pw)
		if err != nil {
			t.Fatal(err)
		}
		in.passwords[name] = pw
		fmt.Fprintf(&usersYAML, "  - {username: %s, mcpttId: %q, passwordHash: %q}\n", name, id, hash)
	}
	usersFile := filepath.Join(dir, "users.yaml")
	if err := os.WriteFile(usersFile, []byte(usersYAML.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	sipPort, sipsPort, idmsPort := freePort(t, "udp"), freePort(t, "tcp"), freePort(t, "tcp")
	in.idmsAddr = "127.0.0.1:" + strconv.Itoa(idmsPort)
	in.sipsAddr = "127.0.0.1:" + strconv.Itoa(sipsPort)
	in.issuer = "https://" + in.idmsAddr + "/idms"
	cfgText := fmt.Sprintf(`configuration:
  domain: %[1]s
  address: 127.0.0.1
  sip: {transport: udp, bind: 127.0.0.1, port: %[2]d, trusted: [127.0.0.1]}
  media: {bind: 127.0.0.1, portMin: 43100, portMax: 43199}
  groups:
    - id: %[3]s
      name: Fire team
      members: [%[4]s, %[5]s]
  clientAccess:
    bind: 127.0.0.1
    port: %[6]d
    certFile: %[7]s/server.pem
    keyFile: %[7]s/server.key
    flowTimer: 30s
  idms:
    listen: %[8]s
    issuer: %[9]s
    signingKeyFile: %[7]s/idms-signing.key
    usersFile: %[10]s
    clients: [{clientId: %[11]s, redirectUri: "%[12]s"}]
logger:
  level: warn
`, domain, sipPort, fireTeam, user88, user89, sipsPort, dir, in.idmsAddr, in.issuer, usersFile, clientID, redirectURI)
	cfgFile := filepath.Join(dir, "mcxcfg.yaml")
	if err := os.WriteFile(cfgFile, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := factory.Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Errorf("run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("run did not stop")
		}
	})
	// ready when both TLS listeners answer a handshake
	deadline := time.Now().Add(10 * time.Second)
	for _, addr := range []string{in.idmsAddr, in.sipsAddr} {
		for {
			c, err := tls.Dial("tcp", addr, in.tlsConfig())
			if err == nil {
				c.Close()
				break
			}
			select {
			case err := <-stopped:
				t.Fatalf("run stopped: %v", err)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never answered: %v", addr, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return in
}

// tlsConfig is the app's: the MCX CA pinned, the IP SAN checked, TLS 1.3.
func (in *instance) tlsConfig() *tls.Config {
	return &tls.Config{RootCAs: in.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
}

// login is the app's first-party native login: POST the form to /authorize, take the code from the 302 (not
// followed), exchange it with the PKCE verifier at /token. It returns the access token.
func (in *instance) login(t *testing.T, username, password string) string {
	t.Helper()
	hc := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: in.tlsConfig()},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
	vb := make([]byte, 32)
	if _, err := rand.Read(vb); err != nil {
		t.Fatal(err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(vb)
	sum := sha256.Sum256([]byte(verifier))
	state := randomPassword(t)
	res, err := hc.PostForm(in.issuer+"/authorize", url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI}, "scope": {scope},
		"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "username": {username}, "password": {password},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", res.StatusCode)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), redirectURI+"?") {
		t.Fatal("authorize: Location is not the redirect URI")
	}
	q := loc.Query()
	if q.Get("state") != state || q.Get("code") == "" || q.Get("iss") != in.issuer {
		t.Fatal("authorize: the redirect lacks the state, the code or the issuer")
	}
	res, err = hc.PostForm(in.issuer+"/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {redirectURI},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&tok) != nil {
		t.Fatalf("token: %d", res.StatusCode)
	}
	if tok.AccessToken == "" || tok.TokenType != "Bearer" || tok.ExpiresIn != 3600 || tok.Scope != scope {
		t.Fatalf("token: type %q, expires_in %d, scope %q", tok.TokenType, tok.ExpiresIn, tok.Scope)
	}
	return tok.AccessToken
}

// sipFlow is one app's TLS flow to the client SIP edge.
type sipFlow struct {
	t    *testing.T
	conn *tls.Conn
	r    *bufio.Reader
	n    int
}

func (in *instance) dialSIP(t *testing.T) *sipFlow {
	t.Helper()
	conn, err := tls.Dial("tcp", in.sipsAddr, in.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &sipFlow{t: t, conn: conn, r: bufio.NewReader(conn)}
}

type sipAnswer struct {
	status  int
	headers map[string]string // lower-case name -> first value
	body    string
}

func (f *sipFlow) request(method, ruri, callID, from string, headers []string, contentType, body string) sipAnswer {
	f.t.Helper()
	f.n++
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", method, ruri)
	fmt.Fprintf(&b, "Via: SIP/2.0/TLS %s;branch=z9hG4bK-e2e-%s-%d;rport\r\n", f.conn.LocalAddr(), callID, f.n)
	b.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <%s>;tag=t%d\r\nTo: <%s>\r\nCall-ID: %s\r\nCSeq: %d %s\r\n", from, f.n, ruri, callID, f.n, method)
	fmt.Fprintf(&b, "Contact: <sip:app@%s;transport=tls>\r\n", f.conn.LocalAddr())
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	if _, err := f.conn.Write([]byte(b.String())); err != nil {
		f.t.Fatal(err)
	}
	return f.read(method)
}

func (f *sipFlow) read(what string) sipAnswer {
	f.t.Helper()
	_ = f.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := f.r.ReadString('\n')
	if err != nil {
		f.t.Fatalf("no answer to %s: %v", what, err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		f.t.Fatalf("answer to %s: status line %q", what, line)
	}
	a := sipAnswer{headers: map[string]string{}}
	a.status, _ = strconv.Atoi(fields[1])
	for {
		h, err := f.r.ReadString('\n')
		if err != nil {
			f.t.Fatalf("answer to %s: %v", what, err)
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		name, value, _ := strings.Cut(h, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if _, ok := a.headers[name]; !ok {
			a.headers[name] = strings.TrimSpace(value)
		}
	}
	if n, _ := strconv.Atoi(a.headers["content-length"]); n > 0 {
		body := make([]byte, n)
		if _, err := io.ReadFull(f.r, body); err != nil {
			f.t.Fatalf("answer to %s: body: %v", what, err)
		}
		a.body = string(body)
	}
	return a
}

func (f *sipFlow) register(token, from string, expires int) sipAnswer {
	f.t.Helper()
	h := []string{"Expires: " + strconv.Itoa(expires)}
	if token != "" {
		h = append(h, "Authorization: Bearer "+token)
	}
	return f.request("REGISTER", "sip:"+domain, "reg-"+f.conn.LocalAddr().String(), from, h, "", "")
}

// member is one app's media: its RTP and floor control sockets, the server's ports for it from the SDP answer, and
// SRTP both ways (the app edge requires it): its own keys in the offer, the server's from the answer.
type member struct {
	t                  *testing.T
	media, floor       *net.UDPConn
	srvMedia, srvFloor int

	mediaKey, floorKey []byte // 30 bytes each: master key || salt
	txMedia, txFloor   *srtp.Context
	rxMedia, rxFloor   *srtp.Context
}

func srtpCtx(t *testing.T, keySalt []byte) *srtp.Context {
	t.Helper()
	c, err := srtp.CreateContext(keySalt[:16], keySalt[16:], srtp.ProtectionProfileAes128CmHmacSha1_80)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 30)
	if _, err := crand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func newMember(t *testing.T) *member {
	t.Helper()
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	m := &member{t: t, media: open(), floor: open(), mediaKey: randomKey(t), floorKey: randomKey(t)}
	m.txMedia, m.txFloor = srtpCtx(t, m.mediaKey), srtpCtx(t, m.floorKey)
	return m
}

// join INVITEs the MCPTT PSI for a chat call of fire-team (TS 24.379 §10.1.2), as cmd/mcx-client does: SDP (PCMU,
// the floor stream) and the MCPTT info in a multipart/mixed body. The From and calling user name someone else: the
// server must take the token's identity.
func (m *member) join(f *sipFlow, token, callID string) sipAnswer {
	m.t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	sdp := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=ptime:20\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:%s\r\n"+
		"m=application %d udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:%s\r\n",
		m.media.LocalAddr().(*net.UDPAddr).Port, b64(m.mediaKey), m.floor.LocalAddr().(*net.UDPAddr).Port, b64(m.floorKey))
	info := `<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><session-type>chat</session-type>` +
		`<mcptt-request-uri type="Normal"><mcpttURI>` + fireTeam + `</mcpttURI></mcptt-request-uri>` +
		`<mcptt-calling-user-id type="Normal"><mcpttURI>sip:spoofed@` + domain + `</mcpttURI></mcptt-calling-user-id></mcptt-Params></mcpttinfo>`
	body := "--mcx\r\nContent-Type: application/sdp\r\n\r\n" + sdp +
		"\r\n--mcx\r\nContent-Type: " + session.InfoContentType + "\r\n\r\n" + info + "\r\n--mcx--\r\n"
	a := f.request("INVITE", "sip:mcptt@"+domain, callID, "sip:spoofed@"+domain,
		[]string{"Authorization: Bearer " + token, "P-Asserted-Identity: <sip:spoofed@" + domain + ">"},
		"multipart/mixed;boundary=mcx", body)
	if a.status == http.StatusOK {
		ans, err := session.ParseOffer([]byte(a.body))
		if err != nil {
			m.t.Fatalf("SDP answer: %v", err)
		}
		m.srvMedia, m.srvFloor = ans.MediaPort, ans.FloorPort
		if ans.MediaCrypto == nil || ans.FloorCrypto == nil {
			m.t.Fatalf("SDP answer without the server's SRTP keys:\n%s", a.body)
		}
		m.rxMedia = srtpCtx(m.t, append(append([]byte(nil), ans.MediaCrypto.Key...), ans.MediaCrypto.Salt...))
		m.rxFloor = srtpCtx(m.t, append(append([]byte(nil), ans.FloorCrypto.Key...), ans.FloorCrypto.Salt...))
	}
	return a
}

// sendVoice sends one SRTP packet of PCMU.
func (m *member) sendVoice(seq uint16) {
	m.t.Helper()
	enc, err := m.txMedia.EncryptRTP(nil, rtpPCMU(seq), nil)
	if err != nil {
		m.t.Fatal(err)
	}
	if _, err := m.media.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: m.srvMedia}); err != nil {
		m.t.Fatal(err)
	}
}

func (m *member) sendFloor(msg arbiter.Message) {
	m.t.Helper()
	enc, err := m.txFloor.EncryptRTCP(nil, msg.Marshal(), nil)
	if err != nil {
		m.t.Fatal(err)
	}
	if _, err := m.floor.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: m.srvFloor}); err != nil {
		m.t.Fatal(err)
	}
}

// expect reads floor messages until one of type want (others, such as Floor Idle, are passed over).
func (m *member) expect(want arbiter.Subtype) arbiter.Message {
	m.t.Helper()
	buf := make([]byte, 1500)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_ = m.floor.SetReadDeadline(deadline)
		n, err := m.floor.Read(buf)
		if err != nil {
			m.t.Fatalf("no %v: %v", want, err)
		}
		plain, err := m.rxFloor.DecryptRTCP(nil, buf[:n], nil)
		if err != nil {
			m.t.Fatalf("floor packet not decrypted with the answer's key: %v", err)
		}
		msg, err := arbiter.Parse(plain)
		if err != nil {
			m.t.Fatalf("floor packet: %v", err)
		}
		if msg.Subtype == want {
			return msg
		}
	}
}

func rtpPCMU(seq uint16) []byte {
	b := make([]byte, 12, 12+160)
	b[0], b[1] = 0x80, 0 // V=2, PT 0 (PCMU)
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[4:], uint32(seq)*160)
	binary.BigEndian.PutUint32(b[8:], 0x88)
	for i := 0; i < 160; i++ {
		b = append(b, 0xFF) // PCMU silence
	}
	return b
}

// The whole client path in one process: PKCE login over HTTPS, REGISTER with the Bearer token over TLS, two users join
// fire-team, a Floor Request over UDP is granted, the talker's RTP reaches the other, and bad tokens get 401.
func TestClientPathEndToEnd(t *testing.T) {
	in := startInstance(t)

	// the public documents
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: in.tlsConfig()}, Timeout: 10 * time.Second}
	for _, p := range []string{"/jwks", "/.well-known/openid-configuration"} {
		res, err := hc.Get(in.issuer + p)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d", p, res.StatusCode)
		}
	}
	// a wrong password: refused, no code
	res, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: in.tlsConfig()},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).PostForm(in.issuer+"/authorize",
		url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI}, "scope": {scope},
			"state": {"s"}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
			"username": {"mcx88"}, "password": {"not-the-password"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d, want 401", res.StatusCode)
	}

	tok88 := in.login(t, "mcx88", in.passwords["mcx88"])
	tok89 := in.login(t, "mcx89", in.passwords["mcx89"])

	// bad tokens: 401 with the Bearer challenge
	bad := in.dialSIP(t)
	if a := bad.register("", user88, 600); a.status != 401 || a.headers["www-authenticate"] != `Bearer realm="tossi-mcx"` {
		t.Fatalf("REGISTER without a token: %d %q", a.status, a.headers["www-authenticate"])
	}
	forged := tok88[:len(tok88)-4] + "AAAA" // the signature changed
	if forged == tok88 {
		forged = tok88[:len(tok88)-4] + "BBBB"
	}
	for _, tok := range []string{"not.a.jwt", forged} {
		if a := bad.register(tok, user88, 600); a.status != 401 ||
			a.headers["www-authenticate"] != `Bearer realm="tossi-mcx", error="invalid_token"` {
			t.Fatalf("REGISTER with a bad token: %d %q", a.status, a.headers["www-authenticate"])
		}
	}

	// both apps register; user 88 claims to be 89 in From: the token decides
	f88, f89 := in.dialSIP(t), in.dialSIP(t)
	if a := f88.register(tok88, user89, 600); a.status != 200 || a.headers["expires"] != "600" {
		t.Fatalf("REGISTER 88: %d expires %q", a.status, a.headers["expires"])
	}
	if a := f89.register(tok89, user89, 600); a.status != 200 {
		t.Fatalf("REGISTER 89: %d", a.status)
	}
	// a token on a flow it did not register: refused
	m88, m89 := newMember(t), newMember(t)
	if a := m88.join(f89, tok88, "call-wrong-flow"); a.status != 403 {
		t.Fatalf("INVITE on another user's flow: %d, want 403", a.status)
	}

	if a := m88.join(f88, tok88, "call-88"); a.status != 200 || a.headers["content-type"] != "application/sdp" {
		t.Fatalf("INVITE 88: %d %q", a.status, a.headers["content-type"])
	}
	m88.expect(arbiter.FloorIdle)
	if a := m89.join(f89, tok89, "call-89"); a.status != 200 {
		t.Fatalf("INVITE 89: %d", a.status)
	}
	m89.expect(arbiter.FloorIdle)

	// 88 presses PTT: granted; 89 is told 88 talks (the token's identity, not the spoofed one)
	m88.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	g := m88.expect(arbiter.FloorGranted)
	if tk := m89.expect(arbiter.FloorTaken); tk.GrantedParty != user88 || g.GrantedSSRC == nil || tk.GrantedSSRC == nil ||
		*tk.GrantedSSRC != *g.GrantedSSRC {
		t.Fatalf("Floor Taken names %q", tk.GrantedParty)
	}

	// 88's voice reaches 89: SRTP from 88 with 88's key, to 89 with the server's key for 89
	for seq := uint16(1); seq <= 3; seq++ {
		m88.sendVoice(seq)
	}
	wire := make([]byte, 1500)
	_ = m89.media.SetReadDeadline(time.Now().Add(3 * time.Second))
	wn, err := m89.media.Read(wire)
	if err != nil {
		t.Fatalf("89 heard nothing: %v", err)
	}
	buf, err := m89.rxMedia.DecryptRTP(nil, wire[:wn], nil)
	if err != nil {
		t.Fatalf("89's voice does not decrypt with 89's key: %v", err)
	}
	n := len(buf)
	if n != 12+160 || buf[1]&0x7f != 0 || binary.BigEndian.Uint16(buf[2:]) != 1 {
		t.Fatalf("89 heard %d bytes, PT %d, seq %d", n, buf[1]&0x7f, binary.BigEndian.Uint16(buf[2:]))
	}

	// 88 lets go and both leave
	m88.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	m89.expect(arbiter.FloorIdle)
	for _, l := range []struct {
		f      *sipFlow
		callID string
	}{{f88, "call-88"}, {f89, "call-89"}} {
		if a := l.f.request("BYE", "sip:mcptt@"+in.sipsAddr, l.callID, user88, nil, "", ""); a.status != 200 {
			t.Fatalf("BYE %s: %d", l.callID, a.status)
		}
	}
	// signed out: an INVITE is refused
	if a := f88.register(tok88, user88, 0); a.status != 200 {
		t.Fatalf("REGISTER Expires 0: %d", a.status)
	}
	if a := m88.join(f88, tok88, "call-after"); a.status != 403 {
		t.Fatalf("INVITE after signing out: %d, want 403", a.status)
	}
}

// A start with a port already taken fails at once, and nothing is left listening.
func TestRunFailsOnAPortInUse(t *testing.T) {
	dir := t.TempDir()
	if err := tlscert.Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	hash, err := idms.HashPassword(randomPassword(t))
	if err != nil {
		t.Fatal(err)
	}
	usersFile := filepath.Join(dir, "users.yaml")
	if err := os.WriteFile(usersFile, []byte("users:\n  - {username: mcx88, mcpttId: \""+user88+"\", passwordHash: \""+hash+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfgFile := filepath.Join(dir, "mcxcfg.yaml")
	cfgText := fmt.Sprintf(`configuration:
  domain: %s
  address: 127.0.0.1
  sip: {bind: 127.0.0.1, port: %d}
  media: {bind: 127.0.0.1, portMin: 43200, portMax: 43299}
  clientAccess: {bind: 127.0.0.1, port: %d, certFile: %s/server.pem, keyFile: %s/server.key}
  idms:
    listen: %s
    issuer: https://127.0.0.1/idms
    signingKeyFile: %s/idms-signing.key
    usersFile: %s
    clients: [{clientId: %s, redirectUri: "%s"}]
`, domain, freePort(t, "udp"), freePort(t, "tcp"), dir, dir, busy.Addr().String(), dir, usersFile, clientID, redirectURI)
	if err := os.WriteFile(cfgFile, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := factory.Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = run(ctx, cfg)
	var opErr *net.OpError
	if err == nil || !strings.Contains(err.Error(), "IdMS") || !errors.As(err, &opErr) {
		t.Fatalf("run with the IdMS port taken: %v", err)
	}
}
