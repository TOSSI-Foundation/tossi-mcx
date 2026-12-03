// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package sipedge

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"strings"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo/sip"
)

// onCallInvite joins the caller to a group call (TS 24.379 §10.1.2: a chat group call). The INVITE carries two
// bodies — the SDP offer and the MCPTT info naming the group — and the answer carries the SDP answer.
func (s *Server) onCallInvite(req *sip.Request, tx sip.ServerTransaction) {
	user := caller(req)
	sdp, info, err := splitBody(req)
	if err != nil {
		logger.SipLog.Infow("Group call INVITE refused", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, sip.StatusBadRequest, "Body not readable")
		return
	}
	offer, err := session.ParseOffer(sdp)
	if err != nil {
		logger.SipLog.Infow("Group call INVITE refused", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, 488, "Not Acceptable Here")
		return
	}
	mi, err := session.ParseInfo(info)
	if err != nil {
		logger.SipLog.Infow("Group call INVITE refused", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, sip.StatusBadRequest, "MCPTT info not readable")
		return
	}

	answer, err := s.calls.Join(session.JoinRequest{Dialog: req.CallID().Value(), User: user, Info: mi, Offer: offer})
	if r, ok := session.IsRefusal(err); ok {
		logger.SipLog.Infow("Group call join refused", "user", logger.MaskIdentity(user), "group", mi.RequestURI,
			"status", r.Code, "reason", r.Reason)
		s.answer(req, tx, r.Code, r.Reason)
		return
	}
	if err != nil {
		logger.SipLog.Errorw("Group call join failed", "user", logger.MaskIdentity(user), "error", err)
		s.answer(req, tx, sip.StatusInternalServerError, "Server Internal Error")
		return
	}
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", answer)
	res.AppendHeader(sip.NewHeader("Contact", "<"+s.cfg.Contact+">"))
	res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	if err := tx.Respond(res); err != nil {
		logger.SipLog.Warnw("Answer not sent", "method", req.Method, "status", 200, "error", err)
	}
}

// onBye ends the member's part in their call.
func (s *Server) onBye(req *sip.Request, tx sip.ServerTransaction) {
	if s.calls == nil || !s.calls.Leave(req.CallID().Value()) {
		s.answer(req, tx, sip.StatusCallTransactionDoesNotExists, "Call/Transaction Does Not Exist")
		return
	}
	s.answer(req, tx, sip.StatusOK, "OK")
}

// caller is who sent the request: the first SIP identity in P-Asserted-Identity — set by the IMS, which checked it —
// else the From header's.
func caller(req *sip.Request) string {
	for _, h := range req.GetHeaders("P-Asserted-Identity") {
		for _, v := range strings.Split(h.Value(), ",") { // one header may carry both the sip: and the tel: identity
			if i, j := strings.Index(v, "<"), strings.Index(v, ">"); i >= 0 && j > i {
				v = v[i+1 : j] // "Alice" <sip:...> -> sip:...
			}
			if id, err := directory.ParseIdentity(v); err == nil {
				return id
			}
		}
	}
	if f := req.From(); f != nil && f.Address.User != "" {
		return directory.Identity(f.Address.Scheme, f.Address.User, f.Address.Host)
	}
	return ""
}

// splitBody takes the SDP and the MCPTT info out of a request: a multipart/mixed body holding both (RFC 2046 §5.1).
// Parts of other types (a resource list, a location) are passed over.
func splitBody(req *sip.Request) (sdp, info []byte, err error) {
	ct := req.ContentType()
	if ct == nil || len(req.Body()) == 0 {
		return nil, nil, errors.New("no body")
	}
	mt, params, err := mime.ParseMediaType(ct.Value())
	if err != nil {
		return nil, nil, fmt.Errorf("Content-Type %q: %w", ct.Value(), err)
	}
	if mt != "multipart/mixed" {
		return nil, nil, fmt.Errorf("body of type %s: want multipart/mixed with the SDP and the MCPTT info", mt)
	}
	r := multipart.NewReader(bytes.NewReader(req.Body()), params["boundary"])
	for {
		part, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("multipart body: %w", err)
		}
		body, err := io.ReadAll(part)
		if err != nil {
			return nil, nil, fmt.Errorf("multipart body: %w", err)
		}
		pt, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		switch pt {
		case "application/sdp":
			sdp = body
		case session.InfoContentType:
			info = body
		}
	}
	if sdp == nil || info == nil {
		return nil, nil, errors.New("the body lacks the SDP or the MCPTT info")
	}
	return sdp, info, nil
}
