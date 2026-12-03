// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo/sip"
)

// Affiliation (TS 24.379 §9.2.2): a client PUBLISHes to the MCPTT service the complete list of groups it listens to,
// as <affiliation group="..."/> elements of a PIDF document (application/pidf+xml). The list lasts for the PUBLISH's
// Expires (at most maxAffiliation) and is replaced by the next one; Expires 0 withdraws it. Groups the user is not a
// member of are left out: nobody affiliates themselves into a group.

const maxAffiliation = time.Hour

var (
	affiliationElem = regexp.MustCompile(`<(?:[\w.-]+:)?affiliation\b([^>]*)>`)
	groupAttr       = regexp.MustCompile(`\bgroup\s*=\s*"([^"]*)"`)
	statusAttr      = regexp.MustCompile(`\bstatus\s*=\s*"([^"]*)"`)
)

// affiliatedGroups reads the groups a PIDF document lists as affiliated (or affiliating): status deaffiliating or
// deaffiliated leaves a group out.
func affiliatedGroups(pidf string) []string {
	var out []string
	for _, m := range affiliationElem.FindAllStringSubmatch(pidf, maxAffiliations) {
		g := groupAttr.FindStringSubmatch(m[1])
		if g == nil {
			continue
		}
		if st := statusAttr.FindStringSubmatch(m[1]); st != nil && strings.HasPrefix(strings.ToLower(st[1]), "deaffiliat") {
			continue
		}
		out = append(out, strings.TrimSpace(g[1]))
	}
	return out
}

const maxAffiliations = 64 // groups one PUBLISH may list

// onPublish takes a client's affiliation list. The user is the token's; the PUBLISH must come on their flow.
func (s *Server) onPublish(req *sip.Request, tx sip.ServerTransaction) {
	f := s.flowOf(req)
	if f == nil {
		s.answer(req, tx, sip.StatusForbidden, "No flow")
		return
	}
	_, user, ok := s.authenticate(req, tx, f)
	if !ok {
		return
	}
	if b, _, _, live := s.liveBinding(user); !live || b.flow != f {
		s.answer(req, tx, sip.StatusForbidden, "Not registered on this connection")
		return
	}
	if !s.isPSI(req.Recipient) {
		s.answer(req, tx, sip.StatusNotFound, "Not a TossiCore MCX service")
		return
	}
	if s.cfg.Affiliations == nil {
		s.answer(req, tx, sip.StatusNotImplemented, "Affiliation not served")
		return
	}
	ttl := maxAffiliation
	if e := req.GetHeader("Expires"); e != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(e.Value())); err == nil && n >= 0 {
			ttl = min(time.Duration(n)*time.Second, maxAffiliation)
		}
	}
	if ttl == 0 {
		s.cfg.Affiliations.Clear(user)
		logger.SipLog.Infow("MC client affiliation withdrawn", "edge", "client", "user", logger.MaskIdentity(user))
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("Expires", "0"))
		s.respond(req, tx, res)
		return
	}
	ct := req.ContentType()
	if ct == nil || !strings.HasPrefix(strings.ToLower(ct.Value()), "application/pidf+xml") {
		s.answer(req, tx, sip.StatusUnsupportedMediaType, "Unsupported Media Type")
		return
	}
	var kept []string
	dropped := 0
	for _, g := range affiliatedGroups(string(req.Body())) {
		if s.groups != nil && s.groups.IsMember(g, user) {
			kept = append(kept, g)
		} else {
			dropped++
		}
	}
	added := s.cfg.Affiliations.Set(user, kept, ttl)
	logger.SipLog.Infow("MC client affiliated", "edge", "client", "user", logger.MaskIdentity(user), "groups", len(kept),
		"not_member_of", dropped, "for", ttl)
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	res.AppendHeader(sip.NewHeader("Expires", strconv.Itoa(int(ttl/time.Second))))
	res.AppendHeader(sip.NewHeader("SIP-ETag", newTag()))
	s.respond(req, tx, res)
	if len(added) > 0 { // groups just switched on: their running calls ring the user in (a refresh adds none)
		go s.lateEntry(user, added)
	}
}
