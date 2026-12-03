// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// InfoContentType is the MIME type of the MCPTT information a client sends with its INVITE (TS 24.379 §F.1).
const InfoContentType = "application/vnd.3gpp.mcptt-info+xml"

// VideoInfoContentType is the MCVideo service's <mcvideoinfo> (TS 24.281 Annex F): the same elements with mcvideo
// in place of mcptt.
const VideoInfoContentType = "application/vnd.3gpp.mcvideo-info+xml"

// Info is what TossiCore MCX reads from the <mcpttinfo> document.
type Info struct {
	SessionType string // what is asked for: "chat", "prearranged", "private", ...
	RequestURI  string // whom: the group (or user) the call is for
	CallingUser string // the caller's MCPTT ID, as the client gives it ("" when it gives none)

	Emergency     bool // <emergency-ind>true: an emergency call (or alert)
	ImminentPeril bool // <imminentperil-ind>true: an imminent peril call
	Broadcast     bool // <broadcast-ind>true: a broadcast group call
	Alert         bool // <alert-ind>true: an emergency alert (MESSAGE)
	AlertCancel   bool // <alert-ind>false: the alert's cancel

	Video bool // an <mcvideoinfo>: the request is for the MCVideo service
}

// The parts of the document read (namespace urn:3gpp:ns:mcpttInfo:1.0; elements match by local name).
type xmlInfo struct {
	XMLName xml.Name  `xml:"mcpttinfo"`
	Params  xmlParams `xml:"mcptt-Params"`
}

type xmlParams struct {
	SessionType   string `xml:"session-type"`
	RequestURI    xmlURI `xml:"mcptt-request-uri"`
	CallingUser   xmlURI `xml:"mcptt-calling-user-id"`
	Emergency     string `xml:"emergency-ind"`
	ImminentPeril string `xml:"imminentperil-ind"`
	Broadcast     string `xml:"broadcast-ind"`
	Alert         string `xml:"alert-ind"`
}

type xmlURI struct {
	Type string `xml:"type,attr"` // "Normal" (in the clear) or "Encrypted" (TS 24.379 §4.9)
	URI  string `xml:"mcpttURI"`
}

// the <mcvideoinfo> shape: read into the same Info
type xmlVideoInfo struct {
	XMLName xml.Name `xml:"mcvideoinfo"`
	Params  struct {
		SessionType   string      `xml:"session-type"`
		RequestURI    xmlVideoURI `xml:"mcvideo-request-uri"`
		CallingUser   xmlVideoURI `xml:"mcvideo-calling-user-id"`
		Emergency     string      `xml:"emergency-ind"`
		ImminentPeril string      `xml:"imminentperil-ind"`
		Broadcast     string      `xml:"broadcast-ind"`
		Alert         string      `xml:"alert-ind"`
	} `xml:"mcvideo-Params"`
}

type xmlVideoURI struct {
	Type string `xml:"type,attr"`
	URI  string `xml:"mcvideoURI"`
}

// ParseInfo reads an <mcpttinfo> document. Encrypted parts (TS 33.180 key material) are not read yet.
func ParseInfo(b []byte) (Info, error) {
	var x xmlInfo
	video := false
	if err := xml.Unmarshal(b, &x); err != nil {
		var v xmlVideoInfo
		if verr := xml.Unmarshal(b, &v); verr != nil {
			return Info{}, fmt.Errorf("MCPTT info is not an <mcpttinfo> (or <mcvideoinfo>) document: %w", err)
		}
		p := v.Params
		x.Params = xmlParams{SessionType: p.SessionType, RequestURI: xmlURI(p.RequestURI), CallingUser: xmlURI(p.CallingUser),
			Emergency: p.Emergency, ImminentPeril: p.ImminentPeril, Broadcast: p.Broadcast, Alert: p.Alert}
		video = true
	}
	p := x.Params
	for _, u := range []xmlURI{p.RequestURI, p.CallingUser} {
		if strings.EqualFold(u.Type, "Encrypted") {
			return Info{}, fmt.Errorf("MCPTT info is encrypted: not read yet")
		}
	}
	yes := func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "true") }
	return Info{
		SessionType:   strings.TrimSpace(p.SessionType),
		RequestURI:    strings.TrimSpace(p.RequestURI.URI),
		CallingUser:   strings.TrimSpace(p.CallingUser.URI),
		Emergency:     yes(p.Emergency),
		ImminentPeril: yes(p.ImminentPeril),
		Broadcast:     yes(p.Broadcast),
		Alert:         yes(p.Alert),
		AlertCancel:   strings.EqualFold(strings.TrimSpace(p.Alert), "false"),
		Video:         video,
	}, nil
}

// Marshal is the <mcpttinfo> document the server sends: with the INVITE to an invited member (which call, for which
// group or user, from whom, how urgent), or with an emergency alert. Values are XML-escaped.
func (i Info) Marshal() []byte {
	var b strings.Builder
	esc := func(s string) string {
		var e strings.Builder
		_ = xml.EscapeText(&e, []byte(s))
		return e.String()
	}
	svc, ns := "mcptt", "urn:3gpp:ns:mcpttInfo:1.0"
	if i.Video {
		svc, ns = "mcvideo", "urn:3gpp:ns:mcvideoInfo:1.0"
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<` + svc + `info xmlns="` + ns + `"><` + svc + `-Params>`)
	if i.SessionType != "" {
		b.WriteString("<session-type>" + esc(i.SessionType) + "</session-type>")
	}
	if i.RequestURI != "" {
		b.WriteString(`<` + svc + `-request-uri type="Normal"><` + svc + `URI>` + esc(i.RequestURI) + `</` + svc + `URI></` + svc + `-request-uri>`)
	}
	if i.CallingUser != "" {
		b.WriteString(`<` + svc + `-calling-user-id type="Normal"><` + svc + `URI>` + esc(i.CallingUser) + `</` + svc + `URI></` + svc + `-calling-user-id>`)
	}
	flag := func(name string, v bool) {
		if v {
			b.WriteString("<" + name + ">true</" + name + ">")
		}
	}
	flag("emergency-ind", i.Emergency)
	flag("imminentperil-ind", i.ImminentPeril)
	flag("broadcast-ind", i.Broadcast)
	switch {
	case i.Alert:
		b.WriteString("<alert-ind>true</alert-ind>")
	case i.AlertCancel:
		b.WriteString("<alert-ind>false</alert-ind>")
	}
	b.WriteString("</" + svc + "-Params></" + svc + "info>")
	return []byte(b.String())
}
