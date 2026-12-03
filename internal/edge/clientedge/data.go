// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/emiago/sipgo/sip"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/mcdata"
)

// MCDataScope is the access token scope MCData requests need (TS 33.180 annex B).
const MCDataScope = "3gpp:mc:data_service"

// DataService is the MCData service (internal/mcdata) as the edge uses it.
type DataService interface {
	Submit(r mcdata.Request) mcdata.Result
}

// SetData serves MCData MESSAGEs (to sip:<DataPSI>@<Domain>) with d. Call it before Run.
func (s *Server) SetData(d DataService) { s.data = d }

var errNotReachable = errors.New("not registered on this edge")

func (s *Server) dataPSIURI() sip.Uri {
	return sip.Uri{Scheme: "sip", User: s.cfg.DataPSI, Host: s.cfg.Domain}
}

func (s *Server) isDataPSI(uri sip.Uri) bool {
	scheme := strings.ToLower(uri.Scheme)
	return s.cfg.DataPSI != "" && (scheme == "sip" || scheme == "sips") &&
		strings.EqualFold(uri.User, s.cfg.DataPSI) && strings.EqualFold(uri.Host, s.cfg.Domain)
}

// onData takes an MCData MESSAGE (a short message, a file's URL, a notification) from a signed-in client and gives
// it to the data service; the service's answer is the MESSAGE's (TS 24.282 §9.2.2.3.1).
func (s *Server) onData(req *sip.Request, tx sip.ServerTransaction, c Claims, user string) {
	if s.data == nil {
		s.answer(req, tx, sip.StatusNotFound, "No data service")
		return
	}
	if !hasScope(c.Scope, MCDataScope) {
		s.answer(req, tx, sip.StatusForbidden, "Token not for MCData")
		return
	}
	bodies, _, err := bodyParts(req.ContentType(), req.Body())
	if err != nil {
		s.answer(req, tx, sip.StatusBadRequest, "Body not read")
		return
	}
	info, err := mcdata.ParseInfo(bodies[mcdata.InfoContentType])
	if err != nil {
		s.answer(req, tx, sip.StatusBadRequest, "No MCData info")
		return
	}
	var targets []string
	if rl := bodies[mcdata.ResourceListsContentType]; rl != nil {
		if targets, err = mcdata.ParseTargets(rl); err != nil {
			s.answer(req, tx, sip.StatusBadRequest, "Resource list not read")
			return
		}
	}
	res := s.data.Submit(mcdata.Request{From: user, Info: info, Targets: targets,
		Signalling: bodies[mcdata.SignallingContentType], Payload: bodies[mcdata.PayloadContentType]})
	s.answer(req, tx, res.Code, res.Reason)
}

// Reachable is whether user is registered on this edge now (mcdata.Courier).
func (s *Server) Reachable(user string) bool {
	_, _, _, ok := s.liveBinding(user)
	return ok
}

// Deliver sends an MCData item to its recipient's client: a MESSAGE over their own flow from the MCData PSI with the
// <mcdatainfo> (who sent it, to which group), the signalling and, for a short message, the payload (TS 24.282
// §9.2.2.4.1.1). A 2xx is delivered; 408, 480 and 503 are tried again later; any other answer is a refusal.
func (s *Server) Deliver(ctx context.Context, it *mcdata.Item) error {
	_, f, target, ok := s.liveBinding(it.To)
	if !ok {
		return errNotReachable
	}
	remote, err := userURI(it.To)
	if err != nil {
		return mcdata.ErrRefused
	}
	parts := []bodyPart{
		{mcdata.InfoContentType, it.Bodies.Info.Marshal()},
		{mcdata.SignallingContentType, it.Bodies.Signalling},
	}
	if it.Bodies.Payload != nil {
		parts = append(parts, bodyPart{mcdata.PayloadContentType, it.Bodies.Payload})
	}
	body, ct := multipartBody(parts)
	d := &sipDialog{callID: newTag() + newTag() + "@" + s.cfg.Domain, localTag: newTag(), localURI: s.dataPSIURI(),
		remoteURI: remote, target: target}
	req := s.newRequest(sip.MESSAGE, f, d, ct, body)
	icsi := mcdata.ICSISDS
	if it.Kind == mcdata.KindFD || it.Bodies.Info.RequestType == mcdata.OneToOneFD {
		icsi = mcdata.ICSIFD
	}
	req.AppendHeader(sip.NewHeader("Accept-Contact", `*;+g.3gpp.icsi-ref="`+url.QueryEscape(icsi)+`";require;explicit`))
	req.AppendHeader(sip.NewHeader("P-Asserted-Service", icsi))
	res, err := s.transact(ctx, f, req)
	if err != nil {
		return err
	}
	switch c := res.StatusCode; {
	case c < 300:
		return nil
	case c == sip.StatusRequestTimeout || c == sip.StatusTemporarilyUnavailable || c == sip.StatusServiceUnavailable:
		return fmt.Errorf("client answered %d", c)
	default:
		return mcdata.ErrRefused
	}
}

type bodyPart struct {
	contentType string
	body        []byte
}

// multipartBody is a multipart/mixed body of the parts (RFC 2046 §5.1) and its Content-Type.
func multipartBody(parts []bodyPart) ([]byte, string) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, p := range parts {
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", p.contentType)
		pw, err := w.CreatePart(h)
		if err == nil {
			_, _ = pw.Write(p.body)
		}
	}
	_ = w.Close()
	return b.Bytes(), "multipart/mixed;boundary=" + w.Boundary()
}

// bodyParts reads a SIP body by content type: each part of a multipart/mixed body (RFC 2046 §5.1), or the one body.
// single is the type of a body that is not multipart ("" for a multipart one). A type given twice keeps its first.
func bodyParts(ct *sip.ContentTypeHeader, body []byte) (m map[string][]byte, single string, err error) {
	m = map[string][]byte{}
	if ct == nil || len(body) == 0 {
		return m, "", nil
	}
	mt, params, err := mime.ParseMediaType(ct.Value())
	if err != nil {
		return nil, "", fmt.Errorf("Content-Type not readable: %w", err)
	}
	if mt != "multipart/mixed" {
		m[mt] = body
		return m, mt, nil
	}
	if params["boundary"] == "" {
		return nil, "", errors.New("multipart body without a boundary")
	}
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for i := 0; ; i++ {
		if i == maxParts {
			return nil, "", errors.New("too many body parts")
		}
		part, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("multipart body: %w", err)
		}
		b, err := io.ReadAll(part)
		if err != nil {
			return nil, "", fmt.Errorf("multipart body: %w", err)
		}
		pt, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if _, seen := m[pt]; !seen && pt != "" {
			m[pt] = b
		}
	}
	return m, "", nil
}
