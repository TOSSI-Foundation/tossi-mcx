// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"bytes"
	"encoding/xml"
	"errors"
)

// The MIME bodies of an MCData SIP MESSAGE (TS 24.282 Annex E, Annex D).
const (
	InfoContentType          = "application/vnd.3gpp.mcdata-info+xml"
	SignallingContentType    = "application/vnd.3gpp.mcdata-signalling"
	PayloadContentType       = "application/vnd.3gpp.mcdata-payload"
	ResourceListsContentType = "application/resource-lists+xml"

	InfoNamespace          = "urn:3gpp:ns:mcdataInfo:1.0"
	resourceListsNamespace = "urn:ietf:params:xml:ns:resource-lists"

	// ICSIs of the MCData services (TS 24.282 §4.x): in the Accept-Contact and P-Asserted-Service of a MESSAGE.
	ICSISDS = "urn:urn-7:3gpp-service.ims.icsi.mcdata.sds"
	ICSIFD  = "urn:urn-7:3gpp-service.ims.icsi.mcdata.fd"

	maxXML     = 16 << 10
	maxTargets = 64
)

// Request types: the <request-type> of a MESSAGE's <mcdatainfo>.
const (
	OneToOneSDS = "one-to-one-sds"
	GroupSDS    = "group-sds"
	OneToOneFD  = "one-to-one-fd"
	GroupFD     = "group-fd"
)

// Info is what TossiCore MCX reads from, and writes into, the <mcdatainfo> body. Identities the server sets itself
// (CallingUser, CallingGroup) are never taken from a client.
type Info struct {
	RequestType  string // OneToOneSDS ...
	RequestURI   string // to the server: the group (group-*); from the server: the recipient
	CallingUser  string // from the server: who sent it (the sender's signed-in identity)
	CallingGroup string // from the server: the group it was sent to (group-*)
	ClientID     string // the sending client's MCData client ID, when given
}

// IsGroup is whether the request is to a group.
func (i Info) IsGroup() bool { return i.RequestType == GroupSDS || i.RequestType == GroupFD }

type xmlContent struct {
	Type   string `xml:"type,attr,omitempty"`
	URI    string `xml:"mcdataURI,omitempty"`
	String string `xml:"mcdataString,omitempty"`
}

func (c *xmlContent) value() string {
	if c == nil {
		return ""
	}
	if c.URI != "" {
		return c.URI
	}
	return c.String
}

func uriContent(v string) *xmlContent {
	if v == "" {
		return nil
	}
	return &xmlContent{Type: "Normal", URI: v}
}

type xmlInfo struct {
	XMLName xml.Name `xml:"mcdatainfo"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Params  struct {
		RequestType  string      `xml:"request-type,omitempty"`
		RequestURI   *xmlContent `xml:"mcdata-request-uri,omitempty"`
		CallingUser  *xmlContent `xml:"mcdata-calling-user-id,omitempty"`
		CallingGroup *xmlContent `xml:"mcdata-calling-group-id,omitempty"`
		ClientID     *xmlContent `xml:"mcdata-client-id,omitempty"`
	} `xml:"mcdata-Params"`
}

// ParseInfo reads an <mcdatainfo> body. Encrypted elements (TS 33.180 §9.3.4) are not served: they read as empty.
func ParseInfo(b []byte) (Info, error) {
	if len(b) > maxXML {
		return Info{}, errors.New("mcdata: mcdatainfo body too large")
	}
	var x xmlInfo
	if err := xml.NewDecoder(bytes.NewReader(b)).Decode(&x); err != nil {
		return Info{}, errors.New("mcdata: mcdatainfo body not read")
	}
	p := x.Params
	return Info{
		RequestType:  p.RequestType,
		RequestURI:   p.RequestURI.value(),
		CallingUser:  p.CallingUser.value(),
		CallingGroup: p.CallingGroup.value(),
		ClientID:     p.ClientID.value(),
	}, nil
}

// Marshal is the <mcdatainfo> body.
func (i Info) Marshal() []byte {
	var x xmlInfo
	x.Xmlns = InfoNamespace
	x.Params.RequestType = i.RequestType
	x.Params.RequestURI = uriContent(i.RequestURI)
	x.Params.CallingUser = uriContent(i.CallingUser)
	x.Params.CallingGroup = uriContent(i.CallingGroup)
	if i.ClientID != "" {
		x.Params.ClientID = &xmlContent{String: i.ClientID}
	}
	b, err := xml.Marshal(x)
	if err != nil {
		return nil // never: only strings, which encoding/xml escapes
	}
	return append([]byte(xml.Header), b...)
}

type xmlResourceLists struct {
	XMLName xml.Name `xml:"resource-lists"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Lists   []struct {
		Entries []struct {
			URI string `xml:"uri,attr"`
		} `xml:"entry"`
	} `xml:"list"`
}

// ParseTargets reads the <entry uri="..."> of a resource list (RFC 4826): who a one-to-one message is for.
func ParseTargets(b []byte) ([]string, error) {
	if len(b) > maxXML {
		return nil, errors.New("mcdata: resource list too large")
	}
	var x xmlResourceLists
	if err := xml.NewDecoder(bytes.NewReader(b)).Decode(&x); err != nil {
		return nil, errors.New("mcdata: resource list not read")
	}
	var out []string
	for _, l := range x.Lists {
		for _, e := range l.Entries {
			if e.URI == "" {
				continue
			}
			if len(out) == maxTargets {
				return nil, errors.New("mcdata: too many targets")
			}
			out = append(out, e.URI)
		}
	}
	return out, nil
}

// MarshalTargets is a resource list of the given URIs.
func MarshalTargets(uris ...string) []byte {
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<resource-lists xmlns="` + resourceListsNamespace + `"><list>`)
	for _, u := range uris {
		b.WriteString(`<entry uri="`)
		_ = xml.EscapeText(&b, []byte(u))
		b.WriteString(`"/>`)
	}
	b.WriteString(`</list></resource-lists>`)
	return b.Bytes()
}
