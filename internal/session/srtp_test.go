// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/pion/srtp/v3"
)

// srtpClient is a test client with SRTP keys: its own (in its offer) and the server's (from the answer).
type srtpClient struct {
	*client
	mediaKey, floorKey *Crypto       // what it sends with
	txMedia, txFloor   *srtp.Context // its sending contexts
	rxMedia, rxFloor   *srtp.Context // made from the answer's keys
}

func randomCrypto(t *testing.T, tag int) *Crypto {
	t.Helper()
	b := make([]byte, 30)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return &Crypto{Tag: tag, Key: b[:16], Salt: b[16:]}
}

func ctxOf(t *testing.T, c *Crypto) *srtp.Context {
	t.Helper()
	x, err := srtp.CreateContext(c.Key, c.Salt, srtp.ProtectionProfileAes128CmHmacSha1_80)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func newSRTPClient(t *testing.T) *srtpClient {
	c := &srtpClient{client: newClient(t), mediaKey: randomCrypto(t, 1), floorKey: randomCrypto(t, 1)}
	c.txMedia, c.txFloor = ctxOf(t, c.mediaKey), ctxOf(t, c.floorKey)
	return c
}

// offer is an RTP/SAVP offer carrying the client's keys.
func (c *srtpClient) offer() Offer {
	c.t.Helper()
	sdp := fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=crypto:%s\r\n"+
		"m=application %d udp MCPTT\r\na=fmtp:MCPTT mc_queueing\r\na=crypto:%s\r\n",
		port(c.media), c.mediaKey, port(c.floor), c.floorKey)
	o, err := ParseOffer([]byte(sdp))
	if err != nil || o.MediaCrypto == nil || o.FloorCrypto == nil {
		c.t.Fatalf("offer: %v (crypto %v %v)", err, o.MediaCrypto, o.FloorCrypto)
	}
	return o
}

func (c *srtpClient) joinSRTP(m *Manager, user, dialog string, require bool) {
	c.t.Helper()
	answer, err := m.Join(JoinRequest{Dialog: dialog, User: user, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: c.offer(), RequireSRTP: require})
	if err != nil {
		c.t.Fatalf("%s join: %v", user, err)
	}
	a, err := ParseOffer(answer)
	if err != nil || a.MediaCrypto == nil || a.FloorCrypto == nil {
		c.t.Fatalf("answer without the server's keys: %v\n%s", err, answer)
	}
	if bytes.Equal(a.MediaCrypto.Key, c.mediaKey.Key) {
		c.t.Fatal("the server answered with the client's own key")
	}
	c.srvMedia, c.srvFloor = a.MediaPort, a.FloorPort
	c.rxMedia, c.rxFloor = ctxOf(c.t, a.MediaCrypto), ctxOf(c.t, a.FloorCrypto)
}

func (c *srtpClient) sendFloorSRTCP(msg arbiter.Message) {
	c.t.Helper()
	enc, err := c.txFloor.EncryptRTCP(nil, msg.Marshal(), nil)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.floor.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.srvFloor}); err != nil {
		c.t.Fatal(err)
	}
}

// expectSRTCP reads floor messages (decrypting them) until one of type want.
func (c *srtpClient) expectSRTCP(want arbiter.Subtype) arbiter.Message {
	c.t.Helper()
	buf := make([]byte, 1500)
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = c.floor.SetReadDeadline(deadline)
		n, err := c.floor.Read(buf)
		if err != nil {
			c.t.Fatalf("no %v: %v", want, err)
		}
		plain, err := c.rxFloor.DecryptRTCP(nil, buf[:n], nil)
		if err != nil {
			c.t.Fatalf("a floor packet that does not decrypt with the answer's key: %v", err)
		}
		m, err := arbiter.Parse(plain)
		if err != nil {
			c.t.Fatal(err)
		}
		if m.Subtype == want {
			return m
		}
	}
}

func (c *srtpClient) sendSRTP(seq uint16) []byte {
	c.t.Helper()
	enc, err := c.txMedia.EncryptRTP(nil, rtp(0, seq), nil)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.media.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.srvMedia}); err != nil {
		c.t.Fatal(err)
	}
	return enc
}

// Voice and floor control both ways under each member's own keys; a replayed packet is dropped; a clear member in
// the same call hears the voice in the clear.
func TestSRTPEndToEndThroughTheRelay(t *testing.T) {
	m := newManager(t)
	a, b := newSRTPClient(t), newSRTPClient(t)
	a.joinSRTP(m, alice, "d-alice", true)
	b.joinSRTP(m, bob, "d-bob", true)
	plain := newClient(t)
	plain.join(m, carol, "d-carol", plain.offer("mc_queueing", "0 PCMU/8000"))

	a.sendFloorSRTCP(arbiter.Message{Subtype: arbiter.FloorRequest})
	a.expectSRTCP(arbiter.FloorGranted)
	b.expectSRTCP(arbiter.FloorTaken)

	enc := a.sendSRTP(7)
	got := b.heard(2 * time.Second)
	if got == nil {
		t.Fatal("bob heard nothing")
	}
	dec, err := b.rxMedia.DecryptRTP(nil, got, nil)
	if err != nil || !bytes.HasSuffix(dec, []byte("beep")) {
		t.Fatalf("bob's packet does not decrypt with his key: %v", err)
	}
	if bytes.Contains(got, []byte("beep")) {
		t.Fatal("the voice crossed the wire in the clear")
	}
	if heard := plain.heard(2 * time.Second); heard == nil || !bytes.HasSuffix(heard, []byte("beep")) {
		t.Fatalf("the clear member did not get the voice in the clear: %x", heard)
	}

	// the same encrypted packet again: a replay, dropped
	if _, err := a.media.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: a.srvMedia}); err != nil {
		t.Fatal(err)
	}
	if again := b.heard(300 * time.Millisecond); again != nil {
		t.Fatal("a replayed packet was forwarded")
	}
}

func TestSRTPPolicy(t *testing.T) {
	m := newManager(t)
	c := newClient(t)
	_, err := m.Join(JoinRequest{Dialog: "d1", User: alice, Info: Info{SessionType: "chat", RequestURI: fireTeam},
		Offer: c.offer("", "0 PCMU/8000"), RequireSRTP: true})
	if r, ok := IsRefusal(err); !ok || r.Code != 488 {
		t.Fatalf("no keys where SRTP is required: %v, want 488", err)
	}
	s := newSRTPClient(t)
	o := s.offer()
	o.FloorCrypto = nil // keys for the voice only
	_, err = m.Join(JoinRequest{Dialog: "d2", User: alice, Info: Info{SessionType: "chat", RequestURI: fireTeam}, Offer: o})
	if r, ok := IsRefusal(err); !ok || r.Code != 488 {
		t.Fatalf("keys for one stream only: %v, want 488", err)
	}
}

func TestParseCrypto(t *testing.T) {
	good := "1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20"
	c, err := ParseCrypto(good)
	if err != nil || c.Tag != 1 || len(c.Key) != 16 || len(c.Salt) != 14 {
		t.Fatalf("RFC 4568 example: %+v %v", c, err)
	}
	for _, bad := range []string{
		"1 AES_CM_128_HMAC_SHA1_32 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz",          // another suite
		"1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4", // MKI
		"1 AES_CM_128_HMAC_SHA1_80 inline:c2hvcnQ=",                                          // too short
		"x AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz",          // tag
	} {
		if _, err := ParseCrypto(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if back, _ := ParseCrypto(c.String()); back == nil || !bytes.Equal(back.Key, c.Key) || !bytes.Equal(back.Salt, c.Salt) {
		t.Fatal("String does not read back")
	}
}

// The relay follows a member's port (NAT latching) only on a packet that passed SRTP or SRTCP: someone else behind
// the member's address cannot take the member's voice away with a packet from another port.
func TestOnlyAnAuthenticPacketMovesTheMedia(t *testing.T) {
	m := newManager(t)
	a, b := newSRTPClient(t), newSRTPClient(t)
	a.joinSRTP(m, alice, "d-alice", true)
	b.joinSRTP(m, bob, "d-bob", true)
	intruder, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer intruder.Close()
	srv := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: b.srvMedia}
	_, _ = intruder.WriteToUDP(rtp(0, 9), srv)                           // clear RTP: not bob's key
	_, _ = intruder.WriteToUDP([]byte{0x80, 201, 0, 1, 0, 0, 0, 1}, srv) // a clear RTCP keepalive
	_, _ = intruder.WriteToUDP([]byte{0x80, 201, 0, 1, 0, 0, 0, 1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: b.srvFloor})
	time.Sleep(100 * time.Millisecond)

	a.sendFloorSRTCP(arbiter.Message{Subtype: arbiter.FloorRequest})
	a.expectSRTCP(arbiter.FloorGranted)
	a.sendSRTP(1)
	buf := make([]byte, 1500)
	_ = b.media.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := b.media.Read(buf); err != nil {
		t.Fatalf("bob's voice went elsewhere: %v", err)
	}
	_ = intruder.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := intruder.Read(buf); err == nil {
		t.Fatalf("the intruder got %d octets of bob's media", n)
	}
}
