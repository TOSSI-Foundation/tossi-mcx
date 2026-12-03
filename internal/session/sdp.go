// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Offer is what TossiCore MCX takes from a client's SDP offer (RFC 8866) for an MCPTT call: one audio stream, and
// the floor control stream "m=application <port> udp MCPTT" with its "a=fmtp:MCPTT" parameters (TS 24.380 §14).
type Offer struct {
	IP        netip.Addr // where the client sends from and receives at
	MediaPort int        // its RTP port
	Formats   []Format   // the audio formats, in the client's order of preference
	FloorPort int        // its floor control port; 0 = none offered
	Floor     FloorParams

	// MediaCrypto and FloorCrypto are the keys the client sends its voice and its floor control with (SDES, RFC 4568
	// a=crypto, AES_CM_128_HMAC_SHA1_80); nil = that stream in the clear.
	MediaCrypto, FloorCrypto *Crypto

	// Video: the media line is m=video (an MCVideo call: H.264, TS 26.281), with an "MCVideo" control line
	// (transmission control, TS 24.581 §12.1.2) in place of "MCPTT". ControlName is the control line's format.
	Video       bool
	ControlName string

	lines []mline // every m= line, in order: the answer must have the same ones (RFC 3264 §6)
}

// Format is one audio format of the offer.
type Format struct {
	PT   uint8  // its RTP payload type number in this client's packets
	Name string // encoding/clock[/channels], as in a=rtpmap: "AMR-WB/16000/1"
	Fmtp string // its a=fmtp parameters, as written
}

// Same says whether two formats are one codec: names compare without case, and one channel is the default.
func (f Format) Same(name string) bool { return canonicalFormat(f.Name) == canonicalFormat(name) }

func canonicalFormat(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), "/1")
}

// FloorParams is the "a=fmtp:MCPTT" parameters (TS 24.380 §14.2).
type FloorParams struct {
	Queueing        bool   // mc_queueing: floor requests may wait in a queue
	Priority        *uint8 // mc_priority=<n>: the highest floor priority
	Granted         bool   // mc_granted: the floor granted in the SIP answer itself
	ImplicitRequest bool   // mc_implicit_request: joining asks for the floor too
}

type mline struct {
	media, proto, fmt string // fmt: the first format, all a rejected line needs
	kind              int
}

const (
	otherLine = iota
	audioLine
	floorLine
)

// staticFormats are the payload types RFC 3551 fixes, which an offer may use without an a=rtpmap.
var staticFormats = map[uint8]string{0: "PCMU/8000", 8: "PCMA/8000", 9: "G722/8000", 18: "G729/8000"}

// ParseOffer reads an SDP offer. Only the first audio line and the first MCPTT line are used; others are kept to be
// declined in the answer.
func ParseOffer(b []byte) (Offer, error) {
	var o Offer
	var sessionIP, audioIP netip.Addr
	var pts []uint8
	names, fmtps := map[uint8]string{}, map[uint8]string{}
	section := -1 // -1 = the session part; else the kind of the m= line being read

	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimRight(raw, "\r")
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		key, val := line[0], line[2:]
		switch key {
		case 'c': // c=IN IP4 192.168.100.2
			ip, err := connectionIP(val)
			if err != nil {
				return Offer{}, err
			}
			switch {
			case section == -1:
				sessionIP = ip
			case section == audioLine:
				audioIP = ip
			}
		case 'm': // m=audio 49170 RTP/AVP 96 97
			f := strings.Fields(val)
			if len(f) < 4 {
				return Offer{}, fmt.Errorf("SDP line %q: m= needs media, port, protocol and a format", line)
			}
			port, err := strconv.Atoi(strings.SplitN(f[1], "/", 2)[0])
			if err != nil || port < 0 || port > 65535 {
				return Offer{}, fmt.Errorf("SDP line %q: port %q", line, f[1])
			}
			kind := otherLine
			switch {
			case (f[0] == "audio" || f[0] == "video") && isRTPProfile(f[2]) && o.MediaPort == 0 && port != 0:
				kind, o.MediaPort, o.Video = audioLine, port, f[0] == "video"
				for _, s := range f[3:] {
					if pt, err := strconv.ParseUint(s, 10, 7); err == nil {
						pts = append(pts, uint8(pt))
					}
				}
			case f[0] == "application" && strings.EqualFold(f[2], "udp") && (f[3] == "MCPTT" || f[3] == "MCVideo") &&
				o.FloorPort == 0 && port != 0:
				kind, o.FloorPort, o.ControlName = floorLine, port, f[3]
			}
			section = kind
			o.lines = append(o.lines, mline{media: f[0], proto: f[2], fmt: f[3], kind: kind})
		case 'a':
			name, value, _ := strings.Cut(val, ":")
			switch {
			case section == audioLine && (name == "rtpmap" || name == "fmtp"):
				ptText, rest, _ := strings.Cut(value, " ")
				pt, err := strconv.ParseUint(ptText, 10, 7)
				if err != nil {
					continue
				}
				if name == "rtpmap" {
					names[uint8(pt)] = strings.TrimSpace(rest)
				} else {
					fmtps[uint8(pt)] = strings.TrimSpace(rest)
				}
			case (section == audioLine || section == floorLine) && name == "crypto":
				c, err := ParseCrypto(value)
				if err != nil {
					continue // a suite this server does not use: the next a=crypto may be one it does (RFC 4568 §7.1.1)
				}
				if section == audioLine && o.MediaCrypto == nil {
					o.MediaCrypto = c
				} else if section == floorLine && o.FloorCrypto == nil {
					o.FloorCrypto = c
				}
			case section == floorLine && name == "fmtp" && strings.HasPrefix(value, o.ControlName+" "):
				fp, err := parseFloorParams(strings.TrimSpace(strings.TrimPrefix(value, o.ControlName)))
				if err != nil {
					return Offer{}, err
				}
				o.Floor = fp
			}
		}
	}

	o.IP = sessionIP
	if audioIP.IsValid() {
		o.IP = audioIP
	}
	if o.MediaPort == 0 {
		return Offer{}, fmt.Errorf("SDP offers no audio stream (and no video stream)")
	}
	if o.FloorPort != 0 && o.Video != (o.ControlName == "MCVideo") {
		return Offer{}, fmt.Errorf("SDP: an MCPTT control line goes with audio, an MCVideo one with video")
	}
	if !o.IP.IsValid() || o.IP.IsUnspecified() {
		return Offer{}, fmt.Errorf("SDP gives no address for its audio (c= line)")
	}
	for _, pt := range pts {
		name, ok := names[pt]
		if !ok {
			name, ok = staticFormats[pt]
		}
		if ok {
			o.Formats = append(o.Formats, Format{PT: pt, Name: name, Fmtp: fmtps[pt]})
		}
	}
	if len(o.Formats) == 0 {
		return Offer{}, fmt.Errorf("SDP audio has no format with a known name (a=rtpmap)")
	}
	return o, nil
}

// connectionIP reads "IN IP4 192.168.100.2" (or IP6); a multicast TTL suffix "/127" is dropped.
func connectionIP(v string) (netip.Addr, error) {
	f := strings.Fields(v)
	if len(f) != 3 || f[0] != "IN" || (f[1] != "IP4" && f[1] != "IP6") {
		return netip.Addr{}, fmt.Errorf("SDP c=%s: want IN IP4 <address>", v)
	}
	ip, err := netip.ParseAddr(strings.SplitN(f[2], "/", 2)[0])
	if err != nil {
		return netip.Addr{}, fmt.Errorf("SDP c=%s: %w", v, err)
	}
	return ip, nil
}

// parseFloorParams reads "mc_queueing;mc_priority=5;mc_implicit_request". Unknown parameters are skipped.
func parseFloorParams(s string) (FloorParams, error) {
	var p FloorParams
	for _, item := range strings.Split(s, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		switch name {
		case "mc_queueing":
			p.Queueing = true
		case "mc_granted":
			p.Granted = true
		case "mc_implicit_request":
			p.ImplicitRequest = true
		case "mc_priority":
			n, err := strconv.ParseUint(value, 10, 8)
			if err != nil {
				return FloorParams{}, fmt.Errorf("SDP a=fmtp:MCPTT mc_priority=%q: 0 to 255", value)
			}
			v := uint8(n)
			p.Priority = &v
		}
	}
	return p, nil
}

func (p FloorParams) String() string {
	var items []string
	if p.Queueing {
		items = append(items, "mc_queueing")
	}
	if p.Priority != nil {
		items = append(items, "mc_priority="+strconv.Itoa(int(*p.Priority)))
	}
	if p.Granted {
		items = append(items, "mc_granted")
	}
	if p.ImplicitRequest {
		items = append(items, "mc_implicit_request")
	}
	return strings.Join(items, ";")
}

// Answer is the server's side of the offer/answer.
type Answer struct {
	IP        netip.Addr  // where members send to
	SessionID uint64      // the o= line's session id
	MediaPort int         // the member's leg: RTP
	Format    Format      // the call's format, with the PT the member uses
	FloorPort int         // the member's leg: floor control
	Floor     FloorParams // the floor parameters the server accepts

	// MediaCrypto and FloorCrypto are the keys the server sends this member's voice and floor control with (its own,
	// one per member and stream); nil = in the clear. Their tags answer the offer's.
	MediaCrypto, FloorCrypto *Crypto
}

// Marshal writes the answer to offer: its audio and MCPTT lines accepted, every other line declined (port 0).
func (a Answer) Marshal(offer Offer) []byte {
	ipv := "IP4"
	if a.IP.Is6() {
		ipv = "IP6"
	}
	var b bytes.Buffer
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	line("v=0")
	line("o=- %d %d IN %s %s", a.SessionID, a.SessionID, ipv, a.IP)
	line("s=TossiCore MCX")
	line("c=IN %s %s", ipv, a.IP)
	line("t=0 0")
	for _, m := range offer.lines {
		switch m.kind {
		case audioLine:
			line("m=%s %d %s %d", m.media, a.MediaPort, m.proto, a.Format.PT)
			line("a=rtpmap:%d %s", a.Format.PT, a.Format.Name)
			if a.Format.Fmtp != "" {
				line("a=fmtp:%d %s", a.Format.PT, a.Format.Fmtp)
			}
			if offer.Video { // a lost picture is asked for again: the server passes it to the sender (RFC 4585)
				line("a=rtcp-fb:%d nack pli", a.Format.PT)
			}
			if a.MediaCrypto != nil {
				line("a=crypto:%s", a.MediaCrypto)
			}
			line("a=sendrecv")
		case floorLine:
			line("m=application %d %s %s", a.FloorPort, m.proto, m.fmt)
			if p := a.Floor.String(); p != "" {
				line("a=fmtp:%s %s", m.fmt, p)
			}
			if a.FloorCrypto != nil {
				line("a=crypto:%s", a.FloorCrypto)
			}
		default:
			line("m=%s 0 %s %s", m.media, m.proto, m.fmt)
		}
	}
	return b.Bytes()
}
