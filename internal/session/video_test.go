// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
)

// videoClient is an MCVideo member with SRTP: H.264 video, transmission control, and its RTCP socket on the video
// port + 1, where the server's keyframe requests arrive.
type videoClient struct {
	*srtpClient
	rtcp *net.UDPConn
}

func newVideoClient(t *testing.T) *videoClient {
	t.Helper()
	lo := net.IPv4(127, 0, 0, 1)
	for i := 0; i < 100; i++ {
		media, err := net.ListenUDP("udp", &net.UDPAddr{IP: lo})
		if err != nil {
			t.Fatal(err)
		}
		p := port(media)
		rtcp, err := net.ListenUDP("udp", &net.UDPAddr{IP: lo, Port: p + 1})
		if err != nil {
			media.Close()
			continue
		}
		floor, err := net.ListenUDP("udp", &net.UDPAddr{IP: lo})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { media.Close(); rtcp.Close(); floor.Close() })
		c := &srtpClient{client: &client{t: t, media: media, floor: floor}, mediaKey: randomCrypto(t, 1), floorKey: randomCrypto(t, 1)}
		c.txMedia, c.txFloor = ctxOf(t, c.mediaKey), ctxOf(t, c.floorKey)
		return &videoClient{srtpClient: c, rtcp: rtcp}
	}
	t.Fatal("no free pair of ports")
	return nil
}

func (c *videoClient) videoOffer() Offer {
	c.t.Helper()
	sdp := fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=video %d RTP/SAVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=42e01f;packetization-mode=1\r\na=crypto:%s\r\n"+
		"m=application %d udp MCVideo\r\na=fmtp:MCVideo mc_queueing\r\na=crypto:%s\r\n",
		port(c.media), c.mediaKey, port(c.floor), c.floorKey)
	o, err := ParseOffer([]byte(sdp))
	if err != nil || !o.Video || o.ControlName != "MCVideo" || !o.Floor.Queueing {
		c.t.Fatalf("video offer: %+v %v", o, err)
	}
	return o
}

func (c *videoClient) joinVideo(m *Manager, user, dialog string) string {
	c.t.Helper()
	answer, err := m.Join(JoinRequest{Dialog: dialog, User: user, Offer: c.videoOffer(), RequireSRTP: true,
		Info: Info{SessionType: "chat", RequestURI: fireTeam, Video: true}})
	if err != nil {
		c.t.Fatalf("%s video join: %v", user, err)
	}
	a, err := ParseOffer(answer)
	if err != nil || !a.Video || a.MediaCrypto == nil {
		c.t.Fatalf("answer: %v\n%s", err, answer)
	}
	c.srvMedia, c.srvFloor = a.MediaPort, a.FloorPort
	c.rxMedia, c.rxFloor = ctxOf(c.t, a.MediaCrypto), ctxOf(c.t, a.FloorCrypto)
	return string(answer)
}

func (c *videoClient) sendTx(msg arbiter.Message) {
	c.t.Helper()
	msg.Dialect = arbiter.DialectMCVideo
	c.sendFloorSRTCP(msg)
}

func (c *videoClient) expectTx(want arbiter.Subtype) arbiter.Message {
	c.t.Helper()
	m := c.expectSRTCP(want)
	if m.Dialect != arbiter.DialectMCVideo {
		c.t.Fatalf("%v came as MCPTT floor control, not MCVideo transmission control", want)
	}
	return m
}

func (c *videoClient) sendVideo(seq uint16, ssrc uint32) {
	c.t.Helper()
	pkt := rtp(96, seq)
	binary.BigEndian.PutUint32(pkt[8:], ssrc)
	enc, err := c.txMedia.EncryptRTP(nil, pkt, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.media.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.srvMedia}); err != nil {
		c.t.Fatal(err)
	}
}

// sendPLI asks for a keyframe of the stream ssrc (RFC 4585 §6.3.1), SRTCP under the client's video key.
func (c *videoClient) sendPLI(ssrc uint32) {
	c.t.Helper()
	pli := []byte{0x81, 206, 0, 2, 0, 0, 0, 9, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(pli[8:], ssrc)
	enc, err := c.txMedia.EncryptRTCP(nil, pli, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.rtcp.WriteToUDP(enc, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.srvMedia + 1}); err != nil {
		c.t.Fatal(err)
	}
}

// expectPLI reads the RTCP port until a keyframe request for ssrc comes (decrypted with the server's key).
func (c *videoClient) expectPLI(ssrc uint32, within time.Duration) {
	c.t.Helper()
	buf := make([]byte, 1500)
	_ = c.rtcp.SetReadDeadline(time.Now().Add(within))
	n, err := c.rtcp.Read(buf)
	if err != nil {
		c.t.Fatalf("no keyframe request: %v", err)
	}
	plain, err := c.rxMedia.DecryptRTCP(nil, buf[:n], nil)
	if err != nil {
		c.t.Fatalf("a keyframe request that does not decrypt with the answer's key: %v", err)
	}
	if len(plain) < 12 || plain[1] != 206 || plain[0]&0x1f != 1 || binary.BigEndian.Uint32(plain[8:]) != ssrc {
		c.t.Fatalf("not a PLI for %X: %x", ssrc, plain)
	}
}

// An MCVideo call over the relay: transmission control in its own dialect, the transmitter's H.264 to the others
// under their own keys, a receiver's keyframe request passed to the transmitter, and one asked by the server when a
// member joins mid-stream. The group's voice call is another call.
func TestAVideoCallThroughTheRelay(t *testing.T) {
	m := newManager(t)
	a, b := newVideoClient(t), newVideoClient(t)
	ans := a.joinVideo(m, alice, "v-alice")
	for _, want := range []string{"m=video ", "a=rtpmap:96 H264/90000", "a=rtcp-fb:96 nack pli", " udp MCVideo", "a=fmtp:MCVideo mc_queueing"} {
		if !strings.Contains(ans, want) {
			t.Fatalf("answer without %q:\n%s", want, ans)
		}
	}
	b.joinVideo(m, bob, "v-bob")

	a.sendFloorSRTCP(arbiter.Message{Subtype: arbiter.FloorRequest}) // MCPTT floor control: not this call's
	a.sendTx(arbiter.Message{Subtype: arbiter.FloorRequest})
	g := a.expectTx(arbiter.FloorGranted)
	if g.GrantedSSRC == nil {
		t.Fatal("Transmission Granted without the SSRC to send with")
	}
	ssrc := *g.GrantedSSRC
	b.expectTx(arbiter.FloorTaken)

	a.sendVideo(1, ssrc)
	buf := make([]byte, 1500)
	_ = b.media.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := b.media.Read(buf)
	if err != nil {
		t.Fatalf("bob got no video: %v", err)
	}
	pkt, err := b.rxMedia.DecryptRTP(nil, buf[:n], nil)
	if err != nil || pkt[1]&0x7f != 96 || binary.BigEndian.Uint32(pkt[8:]) != ssrc {
		t.Fatalf("bob's video: %x %v", pkt, err)
	}

	b.sendPLI(ssrc)
	a.expectPLI(ssrc, 3*time.Second)

	time.Sleep(keyframeEvery + 100*time.Millisecond)
	c := newVideoClient(t)
	c.joinVideo(m, carol, "v-carol")
	a.expectPLI(ssrc, 3*time.Second) // carol's picture starts at a keyframe

	// the same group's voice call is a call of its own
	voice := newSRTPClient(t)
	voice.joinSRTP(m, dan, "d-dan", true)
	if n, _ := m.Stats(); n != 2 {
		t.Fatalf("%d calls, want the video call and the voice call", n)
	}

	a.sendTx(arbiter.Message{Subtype: arbiter.FloorRelease})
	b.expectTx(arbiter.FloorIdle)
}

func TestTheOfferMustBeTheService(t *testing.T) {
	m := newManager(t)
	v := newVideoClient(t)
	if _, err := m.Join(JoinRequest{Dialog: "x", User: alice, Offer: v.videoOffer(), RequireSRTP: true,
		Info: Info{SessionType: "chat", RequestURI: fireTeam}}); err == nil {
		t.Fatal("a video offer joined the voice call")
	}
	a := newSRTPClient(t)
	if _, err := m.Join(JoinRequest{Dialog: "y", User: alice, Offer: a.offer(), RequireSRTP: true,
		Info: Info{SessionType: "chat", RequestURI: fireTeam, Video: true}}); err == nil {
		t.Fatal("an audio offer joined the video call")
	}
	if _, err := ParseOffer([]byte("v=0\r\nc=IN IP4 127.0.0.1\r\nm=video 5000 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n" +
		"m=application 5002 udp MCPTT\r\n")); err == nil {
		t.Fatal("video with MCPTT floor control was taken")
	}
	vp8 := fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nm=video %d RTP/AVP 97\r\na=rtpmap:97 VP8/90000\r\nm=application %d udp MCVideo\r\n",
		port(v.media), port(v.floor))
	o, _ := ParseOffer([]byte(vp8))
	if _, err := m.Join(JoinRequest{Dialog: "z", User: alice, Offer: o, Info: Info{SessionType: "chat", RequestURI: fireTeam, Video: true}}); err == nil {
		t.Fatal("a video call without H.264")
	}
}

// A video transmission may last minutes; a voice turn keeps the 30 s limit (live 2026-11-12: video revoked at 30 s).
func TestAVideoTransmissionIsNotCutAtTheVoiceLimit(t *testing.T) {
	m, _ := newManagerWith(t, arbiter.DefaultConfig())
	if got := m.floorFor(false).StopTalking; got != 30*time.Second {
		t.Fatalf("voice turn %v, want 30s", got)
	}
	if got := m.floorFor(true).StopTalking; got != DefaultVideoTransmit {
		t.Fatalf("video transmission %v, want %v", got, DefaultVideoTransmit)
	}
	m.cfg.VideoTransmit = 2 * time.Minute
	if got := m.floorFor(true).StopTalking; got != 2*time.Minute {
		t.Fatalf("configured video transmission %v, want 2m", got)
	}
}

func TestVideoInfoRoundTrip(t *testing.T) {
	i := Info{SessionType: "prearranged", RequestURI: fireTeam, CallingUser: alice, Emergency: true, Video: true}
	b := i.Marshal()
	if !strings.Contains(string(b), "<mcvideoinfo") || !strings.Contains(string(b), "<mcvideoURI>") {
		t.Fatalf("%s", b)
	}
	back, err := ParseInfo(b)
	if err != nil || back != i {
		t.Fatalf("%+v %v", back, err)
	}
	if v, _ := ParseInfo((Info{SessionType: "chat", RequestURI: fireTeam}).Marshal()); v.Video {
		t.Fatal("an <mcpttinfo> read as video")
	}
}
