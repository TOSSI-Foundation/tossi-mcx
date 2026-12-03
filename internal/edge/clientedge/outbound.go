// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// Requests from the edge to a client: invitations to a call, a BYE when the session layer ends a call, emergency
// alerts. Each goes over the client's own flow and nothing else (RFC 5626 §5.3): its destination is the flow's
// address, which sipgo finds in its connection pool, and the edge's UA cannot open a connection anywhere (noDNS,
// noOutboundTLS), so a client that went away is simply not reached.

const (
	inviteTimeout  = 10 * time.Second // an invited client answers by itself (automatic commencement): quickly
	requestTimeout = 5 * time.Second  // a BYE or a MESSAGE
)

// sipDialog is what the edge needs to send a request inside a dialog (RFC 3261 §12): a BYE when the session layer
// ends the call.
type sipDialog struct {
	callID              string
	localTag, remoteTag string
	localURI, remoteURI sip.Uri // the edge's (the PSI) and the client's addresses in the dialog
	target              sip.Uri // the client's Contact: the Request-URI of the edge's requests
	cseq                uint32  // the edge's last CSeq in the dialog
}

func newTag() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) psiURI() sip.Uri {
	return sip.Uri{Scheme: "sip", User: s.cfg.PSI, Host: s.cfg.Domain}
}

// userURI is the SIP URI of an MCPTT ID (sip:<user>@<host>).
func userURI(id string) (sip.Uri, error) {
	var u sip.Uri
	if err := sip.ParseUri(id, &u); err != nil {
		return sip.Uri{}, err
	}
	return u, nil
}

// transact sends req to f's client over f and returns the final answer.
func (s *Server) transact(ctx context.Context, f *flow, req *sip.Request) (*sip.Response, error) {
	req.SetDestination(f.key)
	req.SetTransport("TLS")
	tx, err := s.client.TransactionRequest(ctx, req, sipgo.ClientRequestAddVia)
	if err != nil {
		return nil, err
	}
	defer tx.Terminate()
	for {
		select {
		case res := <-tx.Responses():
			if res.StatusCode >= 200 {
				return res, nil
			}
		case <-tx.Done():
			if err := tx.Err(); err != nil {
				return nil, err
			}
			return nil, errors.New("transaction ended without an answer")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// write sends a request with no transaction (an ACK) over f.
func (s *Server) write(f *flow, req *sip.Request) error {
	req.SetDestination(f.key)
	req.SetTransport("TLS")
	return s.client.WriteRequest(req, sipgo.ClientRequestAddVia)
}

// newRequest is a request of the edge's in dialog d (From the edge, To the client).
func (s *Server) newRequest(method sip.RequestMethod, f *flow, d *sipDialog, contentType string, body []byte) *sip.Request {
	req := sip.NewRequest(method, d.target)
	from := sip.FromHeader{Address: d.localURI, Params: sip.NewParams()}
	from.Params.Add("tag", d.localTag)
	req.AppendHeader(&from)
	to := sip.ToHeader{Address: d.remoteURI, Params: sip.NewParams()}
	if d.remoteTag != "" {
		to.Params.Add("tag", d.remoteTag)
	}
	req.AppendHeader(&to)
	callID := sip.CallIDHeader(d.callID)
	req.AppendHeader(&callID)
	d.cseq++
	req.AppendHeader(&sip.CSeqHeader{SeqNo: d.cseq, MethodName: method})
	mf := sip.MaxForwardsHeader(70)
	req.AppendHeader(&mf)
	req.AppendHeader(sip.NewHeader("Contact", s.contact(f)))
	if len(body) > 0 {
		req.AppendHeader(sip.NewHeader("Content-Type", contentType))
		req.SetBody(body)
	} else {
		req.SetBody(nil)
	}
	return req
}

// liveBinding is user's registration on this edge, when there is one that has not expired.
func (s *Server) liveBinding(user string) (*binding, *flow, sip.Uri, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.bindings[user]
	if b == nil || !b.expires.After(s.now()) {
		return nil, nil, sip.Uri{}, false
	}
	return b, b.flow, b.contact, true
}

// invite asks user's client into the call in (a pre-arranged, broadcast, emergency or private call) with a delayed
// offer: an INVITE carrying the call's <mcpttinfo> and no SDP. The client answers by itself (automatic
// commencement) with its SDP offer in the 200 OK; the edge joins it to the call and sends the SDP answer in the
// ACK (RFC 3261 §13.2.1, §14). A client not on this edge, or not answering, is left out.
func (s *Server) invite(in session.Initiated, user string) {
	_, f, target, ok := s.liveBinding(user)
	if !ok {
		logger.SipLog.Debugw("Invitation skipped: not registered on the client edge", "edge", "client", "user", logger.MaskIdentity(user))
		s.calls.NotTaken(in.Call, user, false)
		return
	}
	remote, err := userURI(user)
	if err != nil {
		s.calls.NotTaken(in.Call, user, false)
		return
	}
	local, infoType := s.psiURI(), session.InfoContentType
	if in.Info.Video { // an MCVideo call's invitation comes from the MCVideo PSI, with its <mcvideoinfo>
		local, infoType = sip.Uri{Scheme: "sip", User: s.cfg.VideoPSI, Host: s.cfg.Domain}, session.VideoInfoContentType
	}
	d := &sipDialog{callID: newTag() + newTag() + "@" + s.cfg.Domain, localTag: newTag(), localURI: local,
		remoteURI: remote, target: target}
	req := s.newRequest(sip.INVITE, f, d, infoType, in.Info.Marshal())
	ctx, cancel := context.WithTimeout(context.Background(), inviteTimeout)
	defer cancel()
	res, err := s.transact(ctx, f, req)
	if err != nil || res.StatusCode != sip.StatusOK {
		status := 0
		if res != nil {
			status = res.StatusCode
		}
		logger.SipLog.Infow("Invitation not taken", "edge", "client", "user", logger.MaskIdentity(user), "status", status, "error", err)
		s.calls.NotTaken(in.Call, user, status == 603) // 603 Decline: not this call
		return
	}
	if tag, ok := res.To().Params.Get("tag"); ok {
		d.remoteTag = tag
	}
	if c := res.Contact(); c != nil {
		d.target = c.Address
	}
	dialog := dialogKey(f, d.callID)
	var answer []byte
	sdp, _, err := parts(res.ContentType(), res.Body())
	if err == nil && sdp == nil {
		err = errors.New("no SDP offer in the 200 OK")
	}
	if err == nil {
		var offer session.Offer
		if offer, err = session.ParseOffer(sdp); err == nil {
			offer.IP = f.ip // media from where the flow comes from
			answer, err = s.calls.Join(session.JoinRequest{Dialog: dialog, User: user, Invited: in.Call, Info: in.Info,
				Offer: offer, RequireSRTP: !s.cfg.AllowClearMedia})
		}
	}
	ack := s.newRequest(sip.ACK, f, d, "application/sdp", answer)
	ack.CSeq().SeqNo = req.CSeq().SeqNo // the ACK of a 2xx keeps the INVITE's CSeq number (RFC 3261 §13.2.2.4)
	d.cseq = req.CSeq().SeqNo
	if werr := s.write(f, ack); werr != nil {
		logger.SipLog.Infow("ACK not sent", "edge", "client", "user", logger.MaskIdentity(user), "error", werr)
	}
	if err != nil {
		logger.SipLog.Infow("Invited client not joined", "edge", "client", "user", logger.MaskIdentity(user), "error", err)
		s.Leave(dialog)
		go s.bye(f, d, "the join failed")
		return
	}
	s.mu.Lock()
	b := s.bindings[user]
	kept := b != nil && b.flow == f
	if kept {
		b.dialogs[dialog] = in.Call
		b.sip[dialog] = d
	}
	s.mu.Unlock()
	if !kept { // the registration ended while the client was answering: so does its part in the call
		s.calls.Leave(dialog)
		return
	}
	logger.SipLog.Infow("Invited client joined the call", "edge", "client", "user", logger.MaskIdentity(user))
}

// Leave ends a dialog's part in its call (used when an invitation's join half failed).
func (s *Server) Leave(dialog string) { s.calls.Leave(dialog) }

// Removed is the session layer's OnRemoved: it ended a call on its own (hang time, broadcast over, the other party
// gone), and each member on this edge is told with a BYE.
func (s *Server) Removed(dialog, why string) {
	s.mu.Lock()
	var f *flow
	var d *sipDialog
	user := ""
	for _, b := range s.bindings {
		if _, ok := b.dialogs[dialog]; ok {
			f, d, user = b.flow, b.sip[dialog], b.user
			delete(b.dialogs, dialog)
			delete(b.sip, dialog)
			break
		}
	}
	s.mu.Unlock()
	if d != nil {
		s.bye(f, d, why)
		go s.lateEntry(user, nil) // free now: another running call of their groups rings them in (not holding up the next BYE)
	}
}

// lateEntry rings user into the group calls running now that they should be in (session.Manager.LateEntry), one
// after the other, the most urgent first: when they come free (signed in, hung up, their call ended) or start
// listening to groups (only). A client in a call takes a more urgent one or answers 486 Busy Here, and remembers it.
func (s *Server) lateEntry(user string, only []string) {
	for _, in := range s.calls.LateEntry(user, only) {
		logger.SipLog.Infow("Late entry: ringing a member into a running group call", "edge", "client",
			"user", logger.MaskIdentity(user), "group", in.Info.RequestURI, "emergency", in.Info.Emergency)
		s.invite(in, user)
	}
}

// bye ends dialog d at the client. The answer is not waited for long: the session layer has ended the call already.
func (s *Server) bye(f *flow, d *sipDialog, why string) {
	req := s.newRequest(sip.BYE, f, d, "", nil)
	req.AppendHeader(sip.NewHeader("Reason", `SIP;cause=200;text="`+strings.ReplaceAll(why, `"`, "'")+`"`))
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if _, err := s.transact(ctx, f, req); err != nil {
		logger.SipLog.Debugw("BYE not answered", "edge", "client", "error", err)
	}
}

// alert sends an emergency alert (or its cancel) to user's client: a MESSAGE carrying the <mcpttinfo> (TS 24.379
// §12.1.1.3).
func (s *Server) alert(user string, info session.Info) {
	_, f, target, ok := s.liveBinding(user)
	if !ok {
		return
	}
	remote, err := userURI(user)
	if err != nil {
		return
	}
	d := &sipDialog{callID: newTag() + newTag() + "@" + s.cfg.Domain, localTag: newTag(), localURI: s.psiURI(),
		remoteURI: remote, target: target}
	req := s.newRequest(sip.MESSAGE, f, d, session.InfoContentType, info.Marshal())
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	res, err := s.transact(ctx, f, req)
	if err != nil || res.StatusCode >= 300 {
		logger.SipLog.Infow("Emergency alert not delivered", "edge", "client", "user", logger.MaskIdentity(user), "error", err)
	}
}

// onMessage takes a MESSAGE from a registered client: to the MCData PSI, an MCData message (onData, data.go); to the
// MCPTT PSI, an emergency alert or its cancel (<alert-ind>), sent to the group's other members on this edge. The
// sender is the token's user, never the body's.
func (s *Server) onMessage(req *sip.Request, tx sip.ServerTransaction) {
	f := s.flowOf(req)
	if f == nil {
		s.answer(req, tx, sip.StatusForbidden, "No flow")
		return
	}
	c, user, ok := s.authenticate(req, tx, f)
	if !ok {
		return
	}
	if b, _, _, live := s.liveBinding(user); !live || b.flow != f {
		s.answer(req, tx, sip.StatusForbidden, "Not registered on this connection")
		return
	}
	if s.isDataPSI(req.Recipient) {
		s.onData(req, tx, c, user)
		return
	}
	if !s.isPSI(req.Recipient) {
		s.answer(req, tx, sip.StatusNotFound, "Not a TossiCore MCX service")
		return
	}
	_, raw, err := parts(req.ContentType(), req.Body())
	if err != nil || raw == nil {
		s.answer(req, tx, sip.StatusBadRequest, "No MCPTT info")
		return
	}
	mi, err := session.ParseInfo(raw)
	if err != nil || !(mi.Alert || mi.AlertCancel) {
		s.answer(req, tx, sip.StatusBadRequest, "Not an emergency alert")
		return
	}
	if s.groups == nil {
		s.answer(req, tx, sip.StatusNotFound, "No such group")
		return
	}
	g, ok := s.groups.Lookup(mi.RequestURI)
	if !ok {
		s.answer(req, tx, sip.StatusNotFound, "No such group")
		return
	}
	if !s.groups.IsMember(g.ID, user) {
		s.answer(req, tx, sip.StatusForbidden, "Not a member of the group")
		return
	}
	out := session.Info{RequestURI: g.ID, CallingUser: user, Emergency: mi.Alert, Alert: mi.Alert, AlertCancel: mi.AlertCancel}
	if inForce := s.keepAlert(g.ID, user, out); !inForce {
		s.calls.EndEmergency(g.ID) // the last emergency of the group ended: its call is a normal call again
	}
	n := 0
	for _, m := range g.Members {
		if m != user {
			n++
			go s.alert(m, out)
		}
	}
	what := "Emergency alert raised"
	if mi.AlertCancel {
		what = "Emergency alert cancelled"
	}
	logger.SipLog.Warnw(what, "edge", "client", "group", g.ID, "by", logger.MaskIdentity(user), "members", n)
	s.answer(req, tx, sip.StatusOK, "OK")
}

// alertTTL is how long an emergency alert nobody cancelled is still handed to members who sign in.
const alertTTL = time.Hour

// liveAlert is an emergency alert in force: what was sent, and when.
type liveAlert struct {
	info session.Info
	at   time.Time
}

// keepAlert remembers a raised alert (a cancel forgets it), for the members not signed in now and for its raiser
// (pendingAlerts). It reports whether an emergency is still in force in the group (someone else's).
func (s *Server) keepAlert(group, by string, info session.Info) (inForce bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if info.AlertCancel {
		delete(s.alerts[group], by)
		if len(s.alerts[group]) == 0 {
			delete(s.alerts, group)
		}
		return len(s.alerts[group]) > 0
	}
	if s.alerts[group] == nil {
		s.alerts[group] = map[string]liveAlert{}
	}
	s.alerts[group][by] = liveAlert{info, s.now()}
	return true
}

// pendingAlerts sends user the emergency alerts in force in their groups, raised while they were not signed in (or
// before), their own included (so the raiser can still end their emergency after a restart): called when they
// register. Alerts older than alertTTL are dropped.
func (s *Server) pendingAlerts(user string) {
	s.mu.Lock()
	var send []session.Info
	now := s.now()
	for group, by := range s.alerts {
		for who, a := range by {
			if now.Sub(a.at) > alertTTL {
				delete(by, who)
				continue
			}
			if s.groups != nil && s.groups.IsMember(group, user) {
				send = append(send, a.info)
			}
		}
		if len(by) == 0 {
			delete(s.alerts, group)
		}
	}
	s.mu.Unlock()
	for _, info := range send {
		logger.SipLog.Infow("Emergency alert in force handed to a member who signed in", "edge", "client",
			"user", logger.MaskIdentity(user), "group", info.RequestURI, "by", logger.MaskIdentity(info.CallingUser))
		s.alert(user, info)
	}
}

// dialogFromInvite is the edge's view of a dialog a client started: its INVITE and the tag the edge answers with.
func dialogFromInvite(req *sip.Request, localTag string) *sipDialog {
	d := &sipDialog{callID: req.CallID().Value(), localTag: localTag}
	if to := req.To(); to != nil {
		d.localURI = to.Address
	}
	if from := req.From(); from != nil {
		d.remoteURI = from.Address
		d.remoteTag, _ = from.Params.Get("tag")
	}
	if c := req.Contact(); c != nil {
		d.target = c.Address
	} else {
		d.target = d.remoteURI
	}
	if cs := req.CSeq(); cs != nil {
		d.cseq = 0 // the edge's own sequence in the dialog starts with its first request
	}
	return d
}
