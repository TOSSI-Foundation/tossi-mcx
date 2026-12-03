// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// mcx-client is a headless MCPTT client for testing TossiCore MCX straight, without the IMS: it signs in as the
// S-CSCF would (a third-party REGISTER), joins a group's chat call (INVITE), can press PTT and send voice for a while
// (a tone in PCMU), prints the floor control it gets and how much voice it hears, and leaves (BYE).
//
//	mcx-client -server 127.0.0.1:5070 -user sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org \
//	           -group sip:fire-team@ims.mnc001.mcc001.3gppnetwork.org -talk 3s -stay 10s
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
)

func main() {
	server := flag.String("server", "127.0.0.1:5070", "TossiCore MCX's SIP address")
	local := flag.String("local", "127.0.0.1", "this client's IP address (put in its SDP)")
	user := flag.String("user", "", "this client's identity: sip:<IMSI>@<domain>")
	group := flag.String("group", "", "the group to join: sip:<group>@<domain>")
	register := flag.Bool("register", true, "sign in first, as the S-CSCF's third-party REGISTER would")
	talkAfter := flag.Duration("talk-after", time.Second, "wait this long after joining before pressing PTT")
	talk := flag.Duration("talk", 0, "press PTT and talk this long (0: only listen)")
	stay := flag.Duration("stay", 5*time.Second, "stay in the call this long in all")
	flag.Parse()
	if *user == "" || *group == "" {
		fmt.Fprintln(os.Stderr, "mcx-client: -user and -group are needed")
		os.Exit(2)
	}
	domain := (*user)[strings.Index(*user, "@")+1:]
	c, err := newClient(*server, *local, *user, domain)
	if err != nil {
		fail(err)
	}
	if *register {
		if st, _ := c.request("REGISTER", "sip:"+*server, "<"+*user+">", "", "", "Expires: 600"); !strings.HasPrefix(st, "SIP/2.0 200") {
			fail(fmt.Errorf("REGISTER answered %q", st))
		}
		c.say("signed in")
	}
	if err := c.join(*group); err != nil {
		fail(err)
	}
	go c.listen()
	go c.hear()

	start := time.Now()
	if *talk > 0 {
		time.Sleep(*talkAfter)
		c.pressPTT(*talk)
	}
	time.Sleep(time.Until(start.Add(*stay)))
	c.leave()
	c.say(fmt.Sprintf("heard %d voice packets", c.heard.Load()))
}

type client struct {
	sip, floor, media *net.UDPConn
	server            *net.UDPAddr
	user, domain, tag string
	callID            string
	cseq              int
	srvFloor          *net.UDPAddr
	srvMedia          *net.UDPAddr
	granted           chan arbiter.Message
	heard             atomic.Int64
	name              string
}

func newClient(server, local, user, domain string) (*client, error) {
	srv, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return nil, err
	}
	open := func() (*net.UDPConn, error) { return net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(local)}) }
	c := &client{server: srv, user: user, domain: domain, granted: make(chan arbiter.Message, 4),
		tag: fmt.Sprintf("%x", rand.Uint64()), callID: fmt.Sprintf("%x@mcx-client", rand.Uint64())}
	for _, p := range []**net.UDPConn{&c.sip, &c.floor, &c.media} {
		if *p, err = open(); err != nil {
			return nil, err
		}
	}
	name := user
	if i := strings.Index(name, "@"); i > 4 {
		name = "***" + name[i-4:i] // the identity's last 4, as the server logs it
	}
	c.name = name
	return c, nil
}

func (c *client) say(s string) {
	fmt.Printf("%s %s %s\n", time.Now().Format("15:04:05.000"), c.name, s)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "mcx-client:", err)
	os.Exit(1)
}

// request sends a SIP request and returns the final answer's status line and body.
func (c *client) request(method, ruri, to, contentType, body string, headers ...string) (string, string) {
	c.cseq++
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", method, ruri)
	fmt.Fprintf(&b, "Via: SIP/2.0/UDP %s;branch=z9hG4bK-%x;rport\r\n", c.sip.LocalAddr(), rand.Uint64())
	b.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <%s>;tag=%s\r\n", c.user, c.tag)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Call-ID: %s\r\n", c.callID)
	fmt.Fprintf(&b, "CSeq: %d %s\r\n", c.cseq, method)
	fmt.Fprintf(&b, "Contact: <sip:%s>\r\n", c.sip.LocalAddr())
	fmt.Fprintf(&b, "P-Asserted-Identity: <%s>\r\n", c.user)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)

	buf := make([]byte, 8192)
	for try := 0; try < 4; try++ { // UDP: say it again if no answer comes (RFC 3261 timer A, simplified)
		if _, err := c.sip.WriteToUDP([]byte(b.String()), c.server); err != nil {
			fail(err)
		}
		_ = c.sip.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, err := c.sip.Read(buf)
			if err != nil {
				break // retry
			}
			head, resBody, _ := strings.Cut(string(buf[:n]), "\r\n\r\n")
			status, _, _ := strings.Cut(head, "\r\n")
			if strings.HasPrefix(status, "SIP/2.0 1") {
				continue
			}
			return status, resBody
		}
	}
	fail(fmt.Errorf("%s: no answer from %s", method, c.server))
	return "", ""
}

func (c *client) join(group string) error {
	sdp := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %[1]s\r\ns=-\r\nc=IN IP4 %[1]s\r\nt=0 0\r\n"+
		"m=audio %[2]d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"+
		"m=application %[3]d udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\n",
		c.floor.LocalAddr().(*net.UDPAddr).IP, port(c.media), port(c.floor))
	info := `<?xml version="1.0" encoding="UTF-8"?>` + "\r\n" +
		`<mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params><session-type>chat</session-type>` +
		`<mcptt-request-uri type="Normal"><mcpttURI>` + group + `</mcpttURI></mcptt-request-uri>` +
		`<mcptt-calling-user-id type="Normal"><mcpttURI>` + c.user + `</mcpttURI></mcptt-calling-user-id>` +
		`</mcptt-Params></mcpttinfo>`
	body := "--mcx\r\nContent-Type: application/sdp\r\n\r\n" + sdp +
		"\r\n--mcx\r\nContent-Type: " + session.InfoContentType + "\r\n\r\n" + info + "\r\n--mcx--\r\n"
	status, sdpAnswer := c.request("INVITE", "sip:mcptt@"+c.domain, "<sip:mcptt@"+c.domain+">", "multipart/mixed;boundary=mcx", body,
		"Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt\"")
	if !strings.HasPrefix(status, "SIP/2.0 200") {
		return fmt.Errorf("INVITE answered %q", status)
	}
	answer, err := session.ParseOffer([]byte(sdpAnswer))
	if err != nil {
		return fmt.Errorf("SDP answer: %w", err)
	}
	c.srvMedia = &net.UDPAddr{IP: answer.IP.AsSlice(), Port: answer.MediaPort}
	c.srvFloor = &net.UDPAddr{IP: answer.IP.AsSlice(), Port: answer.FloorPort}
	c.ack()
	c.say(fmt.Sprintf("joined %s (media %v, floor %v)", group, c.srvMedia, c.srvFloor))
	return nil
}

func (c *client) ack() {
	msg := fmt.Sprintf("ACK sip:mcptt@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bK-%x\r\nMax-Forwards: 70\r\n"+
		"From: <%s>;tag=%s\r\nTo: <sip:mcptt@%s>\r\nCall-ID: %s\r\nCSeq: %d ACK\r\nContent-Length: 0\r\n\r\n",
		c.domain, c.sip.LocalAddr(), rand.Uint64(), c.user, c.tag, c.domain, c.callID, c.cseq)
	_, _ = c.sip.WriteToUDP([]byte(msg), c.server)
}

func (c *client) leave() {
	status, _ := c.request("BYE", "sip:mcptt@"+c.server.String(), "<sip:mcptt@"+c.domain+">", "", "")
	c.say("left: " + status)
}

// listen prints the floor control messages that come.
func (c *client) listen() {
	buf := make([]byte, 1500)
	for {
		n, err := c.floor.Read(buf)
		if err != nil {
			return
		}
		m, err := arbiter.Parse(buf[:n])
		if err != nil {
			c.say("floor packet not read: " + err.Error())
			continue
		}
		line := m.Subtype.String()
		switch {
		case m.GrantedParty != "":
			line += " by " + mask(m.GrantedParty)
		case m.RejectCause != nil:
			line += fmt.Sprintf(" (cause %d)", *m.RejectCause)
		case m.Queue != nil:
			line += fmt.Sprintf(" (position %d)", m.Queue.Position)
		}
		c.say(line)
		if m.Subtype == arbiter.FloorGranted {
			select {
			case c.granted <- m:
			default:
			}
		}
	}
}

func mask(id string) string {
	if i := strings.Index(id, "@"); i > 4 {
		return "***" + id[i-4:i]
	}
	return "***"
}

// hear counts the voice packets that come.
func (c *client) hear() {
	buf := make([]byte, 1500)
	for {
		if _, err := c.media.Read(buf); err != nil {
			return
		}
		c.heard.Add(1)
	}
}

// pressPTT asks for the floor; when granted, sends a 440 Hz tone for d (one PCMU packet each 20 ms), then lets go.
func (c *client) pressPTT(d time.Duration) {
	c.say("PTT pressed")
	c.sendFloor(arbiter.Message{Subtype: arbiter.FloorRequest})
	var g arbiter.Message
	select {
	case g = <-c.granted:
	case <-time.After(3 * time.Second):
		c.say("PTT released: no grant")
		c.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
		return
	}
	ssrc := rand.Uint32()
	if g.GrantedSSRC != nil {
		ssrc = *g.GrantedSSRC // the SSRC the server gave for this turn
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	sent := 0
	for end := time.Now().Add(d); time.Now().Before(end); <-tick.C {
		_, _ = c.media.WriteToUDP(pcmuPacket(uint16(sent), uint32(sent*160), ssrc, sent), c.srvMedia)
		sent++
	}
	c.sendFloor(arbiter.Message{Subtype: arbiter.FloorRelease})
	c.say(fmt.Sprintf("PTT released after %d voice packets", sent))
}

func (c *client) sendFloor(m arbiter.Message) {
	_, _ = c.floor.WriteToUDP(m.Marshal(), c.srvFloor)
}

// pcmuPacket is RTP packet n: 20 ms (160 samples at 8 kHz) of a 440 Hz tone in G.711 mu-law.
func pcmuPacket(seq uint16, ts, ssrc uint32, n int) []byte {
	b := make([]byte, 12, 12+160)
	b[0], b[1] = 0x80, 0
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[4:], ts)
	binary.BigEndian.PutUint32(b[8:], ssrc)
	for i := 0; i < 160; i++ {
		t := float64(n*160+i) / 8000
		b = append(b, muLaw(int16(8000*math.Sin(2*math.Pi*440*t))))
	}
	return b
}

// muLaw encodes one 16-bit sample in G.711 mu-law.
func muLaw(s int16) byte {
	const bias, clip = 0x84, 32635
	sign := byte(0)
	v := int(s)
	if v < 0 {
		sign, v = 0x80, -v
	}
	v = min(v, clip) + bias
	exp := 7
	for mask := 0x4000; v&mask == 0 && exp > 0; mask >>= 1 {
		exp--
	}
	mant := (v >> (exp + 3)) & 0x0f
	return ^(sign | byte(exp<<4) | byte(mant))
}

func port(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }
