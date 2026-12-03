// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package sipedge is TossiCore MCX's SIP edge: an application server behind the IMS's S-CSCF (TS 24.229 §5.7). The
// S-CSCF sends it the requests for the MC services' PSIs and the third-party REGISTERs of MC users.
package sipedge

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/routing"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// Server is the SIP listener.
type Server struct {
	cfg   Config
	srv   *sipgo.Server
	table *routing.Table
	users *directory.Store // who is signed in, from the third-party REGISTERs
	calls Calls            // where MCPTT sessions go
}

// Config is how the SIP edge presents itself and whom it believes.
type Config struct {
	UserAgent string // the name it gives in its answers: TossiCore-MCX/0.1.0
	Contact   string // the SIP URI it is reached at, for the Contact of its answers: sip:mcptt@192.0.2.10:5070
	// Trusted are the addresses of the SIP core (the S-CSCF). Only requests from them are taken: they say who a
	// user is (the To of a third-party REGISTER, P-Asserted-Identity), and only the IMS checked that. Empty: every
	// address is believed — for tests without an IMS.
	Trusted []netip.Prefix
}

// Calls is the side that runs the calls (session.Manager): a join answers with SDP, or refuses with a *session.Refusal.
type Calls interface {
	Join(session.JoinRequest) ([]byte, error)
	Leave(dialog string) bool
}

// defaultLifetime is a sign-in's length when a REGISTER gives none (RFC 3261 §10.2.1.1: the registrar's default).
const defaultLifetime = time.Hour

// New makes the server.
func New(cfg Config, table *routing.Table, users *directory.Store, calls Calls) (*Server, error) {
	ua, err := sipgo.NewUA(sipgo.WithUserAgent(cfg.UserAgent))
	if err != nil {
		return nil, fmt.Errorf("SIP user agent: %w", err)
	}
	srv, err := sipgo.NewServer(ua)
	if err != nil {
		return nil, fmt.Errorf("SIP server: %w", err)
	}
	s := &Server{cfg: cfg, srv: srv, table: table, users: users, calls: calls}
	srv.OnOptions(s.onOptions) // a keep-alive tells nothing and changes nothing: answered for anyone
	srv.OnRegister(s.fromIMS(s.onRegister))
	srv.OnAck(func(*sip.Request, sip.ServerTransaction) {}) // the 200 OK was taken: nothing to do
	srv.OnBye(s.fromIMS(s.onBye))
	for _, m := range []sip.RequestMethod{sip.INVITE, sip.MESSAGE, sip.SUBSCRIBE, sip.INFO, sip.REFER, sip.PUBLISH} {
		srv.OnRequest(m, s.fromIMS(s.onService))
	}
	return s, nil
}

// fromIMS lets h see only requests from the trusted SIP core; anyone else is answered 403.
func (s *Server) fromIMS(h sipgo.RequestHandler) sipgo.RequestHandler {
	return func(req *sip.Request, tx sip.ServerTransaction) {
		if !s.trusted(req.Source()) {
			logger.SipLog.Warnw("Request from outside the IMS refused", "method", req.Method, "from", req.Source())
			s.answer(req, tx, sip.StatusForbidden, "Not from the IMS")
			return
		}
		h(req, tx)
	}
}

// trusted says whether source ("192.0.2.10:6060") is one of the trusted addresses.
func (s *Server) trusted(source string) bool {
	if len(s.cfg.Trusted) == 0 {
		return true
	}
	ap, err := netip.ParseAddrPort(source)
	if err != nil {
		return false
	}
	for _, p := range s.cfg.Trusted {
		if p.Contains(ap.Addr().Unmap()) {
			return true
		}
	}
	return false
}

// Serve listens on transport ("udp", "tcp") and addr ("0.0.0.0:5070") until ctx ends.
func (s *Server) Serve(ctx context.Context, transport, addr string) error {
	return s.srv.ListenAndServe(ctx, transport, addr)
}

// onOptions answers the SIP core's keep-alive.
func (s *Server) onOptions(req *sip.Request, tx sip.ServerTransaction) {
	s.answer(req, tx, sip.StatusOK, "OK")
}

// onRegister takes the S-CSCF's third-party REGISTER of a user (TS 24.229 §5.4.1.7, TS 24.379 §7.2.1): the user in To
// signed in for Expires seconds, or signed out (Expires 0). Service authorisation (the MC ID and its access token)
// comes on top of this later.
func (s *Server) onRegister(req *sip.Request, tx sip.ServerTransaction) {
	id := identity(req.To())
	if id == "" {
		logger.SipLog.Warnw("Third-party REGISTER without a user in To: refused", "from", req.Source())
		s.answer(req, tx, sip.StatusBadRequest, "No user in To")
		return
	}
	lifetime := registerLifetime(req)
	switch {
	case lifetime == 0:
		was := s.users.Deregister(id)
		logger.SipLog.Infow("MC user signed out", "user", logger.MaskIdentity(id), "was_signed_in", was)
	case s.users.Register(id, lifetime):
		logger.SipLog.Debugw("MC user sign-in renewed", "user", logger.MaskIdentity(id), "for", lifetime)
	default:
		logger.SipLog.Infow("MC user signed in", "user", logger.MaskIdentity(id), "for", lifetime)
	}
	s.answer(req, tx, sip.StatusOK, "OK")
}

// identity is the user's public identity from a To header: scheme, user and host, without display name, port or
// parameters, the host in lower case (RFC 3261 §19.1.4: hosts compare without case, user parts with it) —
// sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org. "" when there is no user.
func identity(to *sip.ToHeader) string {
	if to == nil || to.Address.User == "" {
		return ""
	}
	return directory.Identity(to.Address.Scheme, to.Address.User, to.Address.Host)
}

// registerLifetime is how long a REGISTER signs in for: the Contact's expires parameter, else the Expires header, else
// the default (RFC 3261 §10.2.1.1). 0 signs out; an unreadable or negative value counts as the default.
func registerLifetime(req *sip.Request) time.Duration {
	if c := req.Contact(); c != nil {
		if v, ok := c.Params.Get("expires"); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				return time.Duration(n) * time.Second
			}
		}
	}
	if h := req.GetHeader("Expires"); h != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(h.Value())); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	return defaultLifetime
}

// onService sends a request for an MC service's PSI to that service: an INVITE to MCPTT is a group call join; what
// is not served yet is answered 501.
func (s *Server) onService(req *sip.Request, tx sip.ServerTransaction) {
	uri := req.Recipient.String()
	svc, ok := s.table.ServiceFor(uri)
	if !ok {
		logger.SipLog.Warnw("Request for no TossiCore MCX service", "method", req.Method, "uri", uri, "from", req.Source())
		s.answer(req, tx, sip.StatusNotFound, "Not a TossiCore MCX service")
		return
	}
	if svc == routing.MCPTT && req.Method == sip.INVITE && s.calls != nil {
		s.onCallInvite(req, tx)
		return
	}
	logger.SipLog.Infow("Request for an MC service", "service", svc, "method", req.Method,
		"from", logger.MaskIdentity(caller(req)))
	s.answer(req, tx, sip.StatusNotImplemented, "Not yet served")
}

func (s *Server) answer(req *sip.Request, tx sip.ServerTransaction, code int, reason string) {
	if err := tx.Respond(sip.NewResponseFromRequest(req, code, reason, nil)); err != nil {
		logger.SipLog.Warnw("Answer not sent", "method", req.Method, "status", code, "error", err)
	}
}
