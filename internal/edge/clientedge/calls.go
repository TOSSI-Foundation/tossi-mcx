// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo/sip"
)

// maxParts bounds the parts read from a multipart body (SDP, MCPTT info, maybe a resource list and a location).
const maxParts = 8

// dialogKey is the session-layer dialog of a call on flow f: the client's Call-ID within its own flow, so no client
// can name (re-INVITE into, or end) a dialog of another flow, and no client Call-ID meets an IMS-side one.
func dialogKey(f *flow, callID string) string { return "client:" + f.key + ":" + callID }

// onInvite joins the token's user to a group's chat call (TS 24.379 §10.1.2), as the IMS edge does, with three
// differences: the caller is the token's MCPTT ID, the INVITE must come on the flow holding their registration, and
// their media is expected from the flow's source IP, not the SDP c= line (UE traffic may be NATed at N6).
func (s *Server) onInvite(req *sip.Request, tx sip.ServerTransaction) {
	f := s.flowOf(req)
	if f == nil {
		s.answer(req, tx, sip.StatusForbidden, "No flow")
		return
	}
	_, user, ok := s.authenticate(req, tx, f)
	if !ok {
		return
	}
	video := s.isVideoPSI(req.Recipient)
	if !s.isPSI(req.Recipient) && !video {
		logger.SipLog.Infow("Client INVITE refused: not an MCX service", "edge", "client", "user", logger.MaskIdentity(user))
		s.answer(req, tx, sip.StatusNotFound, "Not a TossiCore MCX service")
		return
	}
	s.mu.Lock()
	b := s.bindings[user]
	live := b != nil && b.flow == f && b.expires.After(s.now())
	dialog := dialogKey(f, req.CallID().Value())
	full := false
	if live {
		_, again := b.dialogs[dialog]
		full = !again && len(b.dialogs) >= maxDialogsPerBinding
	}
	s.mu.Unlock()
	if !live {
		logger.SipLog.Infow("Client INVITE refused: not registered on this flow", "edge", "client",
			"user", logger.MaskIdentity(user), "from", f.key)
		s.answer(req, tx, sip.StatusForbidden, "Not registered on this connection")
		return
	}
	if full {
		s.answer(req, tx, sip.StatusBusyHere, "Too many calls")
		return
	}

	sdp, info, err := splitBody(req)
	if err != nil {
		logger.SipLog.Infow("Client INVITE refused", "edge", "client", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, sip.StatusBadRequest, "Body not readable")
		return
	}
	offer, err := session.ParseOffer(sdp)
	if err != nil {
		logger.SipLog.Infow("Client INVITE refused", "edge", "client", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, 488, "Not Acceptable Here")
		return
	}
	mi, err := session.ParseInfo(info)
	if err != nil {
		logger.SipLog.Infow("Client INVITE refused", "edge", "client", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, sip.StatusBadRequest, "MCPTT info not readable")
		return
	}
	if mi.Video != video || offer.Video != video {
		s.answer(req, tx, 488, "Not this service's call: MCVideo is video to sip:"+s.cfg.VideoPSI+", MCPTT is voice")
		return
	}
	mi.CallingUser = user // what the client says it is (mcptt-calling-user-id) is not believed
	offer.IP = f.ip       // media from where the flow comes from: ports are latched by the relay
	initiates := mi.SessionType == "prearranged" || mi.SessionType == "private"
	group := mi.RequestURI                              // the call's key in the session layer
	if s.groups != nil && mi.SessionType != "private" { // a private call names a user, not a group
		g, ok := s.groups.Lookup(mi.RequestURI)
		if !ok {
			s.answer(req, tx, sip.StatusNotFound, "No such group")
			return
		}
		if !s.groups.IsMember(g.ID, user) {
			logger.SipLog.Infow("Client INVITE refused: not a member", "edge", "client", "user", logger.MaskIdentity(user),
				"group", g.ID)
			s.answer(req, tx, sip.StatusForbidden, "Not a member of the group")
			return
		}
		group = g.ID
	}

	jr := session.JoinRequest{Dialog: dialog, User: user, Info: mi, Offer: offer, RequireSRTP: !s.cfg.AllowClearMedia,
		RunningOnly: mi.SessionType == "chat" && runningOnly(req)}
	var answer []byte
	var started session.Initiated
	if initiates { // a call that invites people: the session layer says whom (pre-arranged, broadcast, emergency, private)
		started, err = s.calls.Initiate(jr)
		answer, group = started.Answer, started.Call
	} else {
		answer, err = s.calls.Join(jr)
	}
	if r, ok := session.IsRefusal(err); ok {
		logger.SipLog.Infow("Client group call join refused", "edge", "client", "user", logger.MaskIdentity(user),
			"group", group, "status", r.Code, "reason", r.Reason)
		s.answer(req, tx, r.Code, r.Reason)
		return
	}
	if err != nil {
		logger.SipLog.Errorw("Client group call join failed", "edge", "client", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, sip.StatusInternalServerError, "Server Internal Error")
		return
	}

	s.mu.Lock()
	still := s.bindings[user] == b && b.expires.After(s.now())
	localTag := newTag()
	if still {
		for d, g := range b.dialogs { // the session layer ended the user's older dialog in this group's call
			if g == group && d != dialog {
				delete(b.dialogs, d)
				delete(b.sip, d)
			}
		}
		b.dialogs[dialog] = group
		if old := b.sip[dialog]; old != nil {
			localTag = old.localTag // a re-INVITE: the dialog keeps its tags
		} else {
			b.sip[dialog] = dialogFromInvite(req, localTag)
		}
	}
	s.mu.Unlock()
	if !still { // the registration ended while joining: so does the call
		s.calls.Leave(dialog)
		s.answer(req, tx, sip.StatusForbidden, "Registration ended")
		return
	}
	logger.SipLog.Infow("MC client joined a group call", "edge", "client", "user", logger.MaskIdentity(user), "group", group)
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", answer)
	if to := res.To(); to != nil && !to.Params.Has("tag") {
		to.Params.Add("tag", localTag) // a 2xx to an INVITE names the edge's side of the dialog (RFC 3261 §8.2.6.2)
	}
	res.AppendHeader(sip.NewHeader("Contact", s.contact(f)))
	res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	s.respond(req, tx, res)
	for _, u := range started.Invite { // after the initiator's answer: they hold the call, the others come in
		go s.invite(started, u)
	}
}

// onBye ends the client's part in a call; only the flow that holds the dialog may end it.
func (s *Server) onBye(req *sip.Request, tx sip.ServerTransaction) {
	f := s.flowOf(req)
	if f == nil {
		s.answer(req, tx, sip.StatusCallTransactionDoesNotExists, "Call/Transaction Does Not Exist")
		return
	}
	dialog := dialogKey(f, req.CallID().Value())
	s.mu.Lock()
	b := s.bindings[f.user]
	owned := false
	if f.user != "" && b != nil && b.flow == f {
		_, owned = b.dialogs[dialog]
	}
	if owned {
		delete(b.dialogs, dialog)
		delete(b.sip, dialog)
	}
	s.mu.Unlock()
	leave := s.calls.Leave
	hungUp := userHungUp(req)
	if hungUp {
		leave = s.calls.HungUp
	}
	if !owned || !leave(dialog) {
		s.answer(req, tx, sip.StatusCallTransactionDoesNotExists, "Call/Transaction Does Not Exist")
		return
	}
	logger.SipLog.Infow("MC client left a group call", "edge", "client", "user", logger.MaskIdentity(b.user), "hung_up", hungUp)
	s.answer(req, tx, sip.StatusOK, "OK")
	go s.lateEntry(b.user, nil) // free now: the other running calls of their groups ring them in
}

// userHungUp says whether a client's BYE is its user hanging up (Reason: SIP;cause=200;text="user hung up"): late
// entry then does not ring them into that call again. A BYE for another reason (a more urgent call took over, the app
// goes offline, a switch to another call) leaves them free to be rung in again.
func userHungUp(req *sip.Request) bool {
	h := req.GetHeader("Reason")
	return h != nil && strings.Contains(strings.ToLower(h.Value()), `text="user hung up"`)
}

// runningOnly says whether a client's chat join only wants the group's call running now (Tossi-Join: running): a
// switch to a call it was told about, which must never start an empty call.
func runningOnly(req *sip.Request) bool {
	h := req.GetHeader("Tossi-Join")
	return h != nil && strings.EqualFold(strings.TrimSpace(h.Value()), "running")
}

// isPSI says whether uri is the MCPTT service: sip(s):<PSI>@<domain>, user and host compared without case, a port and
// parameters allowed.
func (s *Server) isVideoPSI(uri sip.Uri) bool {
	scheme := strings.ToLower(uri.Scheme)
	return s.cfg.VideoPSI != "" && (scheme == "sip" || scheme == "sips") &&
		strings.EqualFold(uri.User, s.cfg.VideoPSI) && strings.EqualFold(uri.Host, s.cfg.Domain)
}

func (s *Server) isPSI(uri sip.Uri) bool {
	scheme := strings.ToLower(uri.Scheme)
	return (scheme == "sip" || scheme == "sips") && strings.EqualFold(uri.User, s.cfg.PSI) && strings.EqualFold(uri.Host, s.cfg.Domain)
}

// parts reads a SIP body for its SDP and its MCPTT info: a multipart/mixed body (RFC 2046 §5.1), or a body that is
// one of the two. What is not there comes back nil; other parts are passed over.
func parts(ct *sip.ContentTypeHeader, body []byte) (sdp, info []byte, err error) {
	m, single, err := bodyParts(ct, body)
	if err != nil {
		return nil, nil, err
	}
	if single != "" && single != "application/sdp" && single != session.InfoContentType {
		return nil, nil, fmt.Errorf("body of type %s", single)
	}
	return m["application/sdp"], m[session.InfoContentType], nil
}

// splitBody takes the SDP and the call's info (<mcpttinfo>, or <mcvideoinfo> for MCVideo) out of a multipart/mixed
// body (RFC 2046 §5.1), as the IMS edge does; parts of other types are passed over.
func splitBody(req *sip.Request) (sdp, info []byte, err error) {
	m, single, err := bodyParts(req.ContentType(), req.Body())
	if err != nil {
		return nil, nil, err
	}
	if single != "" {
		return nil, nil, fmt.Errorf("body of type %s: want multipart/mixed with the SDP and the call's info", single)
	}
	info = m[session.InfoContentType]
	if info == nil {
		info = m[session.VideoInfoContentType]
	}
	if m["application/sdp"] == nil || info == nil {
		return nil, nil, errors.New("the body lacks the SDP or the call's info")
	}
	return m["application/sdp"], info, nil
}
