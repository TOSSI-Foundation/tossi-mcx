// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package routing tells which MC service a SIP request is for. Every MC service has a public service identity (PSI,
// TS 23.379 §5.3, TS 24.379 §4.1): the SIP core sends the requests for sip:mcptt@<domain> to the MCPTT server, for
// sip:mcdata@<domain> to the MCData server, and so on.
package routing

import "strings"

// Service is one MC service.
type Service string

const (
	MCPTT   Service = "mcptt"
	MCData  Service = "mcdata"
	MCVideo Service = "mcvideo"
)

// Table is the PSIs this server serves: the user part of each PSI, in its home domain.
type Table struct {
	domain string             // ims.mnc001.mcc001.3gppnetwork.org, lower case
	byUser map[string]Service // "mcptt" -> MCPTT, lower case
}

// NewTable builds the table for a domain and the user part of each service's PSI (the configuration's psi section).
func NewTable(domain, mcptt, mcdata, mcvideo string) *Table {
	return &Table{
		domain: strings.ToLower(domain),
		byUser: map[string]Service{
			strings.ToLower(mcptt):   MCPTT,
			strings.ToLower(mcdata):  MCData,
			strings.ToLower(mcvideo): MCVideo,
		},
	}
}

// ServiceFor says which MC service a Request-URI addresses:
//
//	"sip:mcptt@ims.mnc001.mcc001.3gppnetwork.org"                 -> MCPTT, true
//	"sips:MCData@IMS.mnc001.mcc001.3gppnetwork.org:5070;transport=tcp" -> MCData, true
//	"sip:alice@ims.mnc001.mcc001.3gppnetwork.org"                 -> "", false (a user, not a PSI)
//	"sip:mcptt@other.example.org"                                 -> "", false (another domain)
//
// The scheme is sip or sips; the user part and the host compare without case (RFC 3261 §19.1.4 — host always, and
// TossiCore's PSIs are lower case); a port and URI parameters after the host do not matter.
func (t *Table) ServiceFor(uri string) (Service, bool) {
	s := strings.ToLower(uri)

	// the scheme: sips (SIP over TLS) or sip; anything else (tel:, http:, none) is no PSI
	rest, ok := strings.CutPrefix(s, "sips:")
	if !ok {
		rest, ok = strings.CutPrefix(s, "sip:")
		if !ok {
			return "", false
		}
	}

	// user@host: a PSI always has a user part (mcptt, mcdata, mcvideo)
	user, hostPart, ok := strings.Cut(rest, "@")
	if !ok || user == "" {
		return "", false
	}

	// the host ends where a port (:5070) or the parameters (;transport=udp) begin
	host := hostPart
	if i := strings.IndexAny(hostPart, ":;"); i >= 0 {
		host = hostPart[:i]
	}
	if host != t.domain {
		return "", false
	}

	svc, ok := t.byUser[user]
	return svc, ok
}
