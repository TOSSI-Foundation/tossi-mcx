// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo/sip"
)

// binding is one user's registration: their MCPTT ID bound to the flow it came on until expires.
type binding struct {
	user    string
	flow    *flow
	expires time.Time
	timer   *time.Timer
	dialogs map[string]string     // the session-layer dialogs of the user's calls on this binding -> their call
	sip     map[string]*sipDialog // the same dialogs' SIP state, for the edge's own requests in them (a BYE)
	contact sip.Uri               // the client's Contact: where the edge's requests go (over the flow)
}

// unbindLocked ends b: forgotten, its flow freed, the user's client sign-in ended. It returns the dialogs whose calls the caller
// must end (outside s.mu). s.mu must be held.
func (s *Server) unbindLocked(b *binding) []string {
	if s.bindings[b.user] != b {
		return nil
	}
	delete(s.bindings, b.user)
	if b.flow.user == b.user {
		b.flow.user = ""
		if s.flows[b.flow.key] == b.flow { // still open: it must register again within RegisterWithin
			s.setUnboundLocked(b.flow, true)
		}
	}
	if b.timer != nil {
		b.timer.Stop()
	}
	s.users.DeregisterFrom(directory.FromClient, b.user) // the user's IMS-side sign-in, if any, stays
	dialogs := make([]string, 0, len(b.dialogs))
	for d := range b.dialogs {
		dialogs = append(dialogs, d)
	}
	b.dialogs, b.sip = nil, nil
	if s.cfg.Affiliations != nil {
		s.cfg.Affiliations.Clear(b.user) // signed out: no list of theirs is left in force
	}
	if s.cfg.OnRegistration != nil {
		s.cfg.OnRegistration(b.user, netip.AddrPort{}, netip.AddrPort{}, false)
	}
	return dialogs
}

// expire ends b if it is still the user's binding and its time is up (a renewal moves expires; a stale timer then
// finds it in the future).
func (s *Server) expire(b *binding) {
	s.mu.Lock()
	if s.bindings[b.user] != b || b.expires.After(s.now()) {
		s.mu.Unlock()
		return
	}
	dialogs := s.unbindLocked(b)
	s.mu.Unlock()
	s.leave(dialogs)
	logger.SipLog.Infow("MC client registration expired", "edge", "client", "user", logger.MaskIdentity(b.user),
		"calls_left", len(dialogs))
}

// authenticate checks the request's Bearer token. On success it returns the token's claims and the user's canonical
// MCPTT ID; otherwise it has answered 401 (no, bad or expired token) or 403 (a token not for MCPTT), and closes the
// flow after too many refusals.
func (s *Server) authenticate(req *sip.Request, tx sip.ServerTransaction, f *flow) (Claims, string, bool) {
	tok, given := bearerToken(req)
	if tok == "" {
		s.unauthorized(req, tx, f, given, "no Bearer token")
		return Claims{}, "", false
	}
	c, err := s.v.Verify(tok)
	if err != nil {
		s.unauthorized(req, tx, f, true, "token refused")
		return Claims{}, "", false
	}
	user, err := directory.ParseIdentity(c.MCPTTID)
	if err != nil {
		s.unauthorized(req, tx, f, true, "token has no MCPTT ID")
		return Claims{}, "", false
	}
	if !c.Expiry.After(s.now()) {
		s.unauthorized(req, tx, f, true, "token expired")
		return Claims{}, "", false
	}
	if !hasScope(c.Scope, MCPTTScope) {
		logger.SipLog.Infow("Client request refused: token not for MCPTT", "edge", "client", "method", req.Method,
			"user", logger.MaskIdentity(user))
		res := sip.NewResponseFromRequest(req, sip.StatusForbidden, "Token not for MCPTT", nil)
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Bearer realm="`+realm+`", error="insufficient_scope"`))
		s.respond(req, tx, res)
		return Claims{}, "", false
	}
	return c, user, true
}

// unauthorized answers 401 with the Bearer challenge; the flow is closed after maxAuthFailures of them.
func (s *Server) unauthorized(req *sip.Request, tx sip.ServerTransaction, f *flow, given bool, why string) {
	s.mu.Lock()
	f.failures++
	n := f.failures
	s.mu.Unlock()
	logger.SipLog.Infow("Client request refused: not authorised", "edge", "client", "method", req.Method,
		"from", f.key, "why", why, "failures", n)
	res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
	res.AppendHeader(sip.NewHeader("WWW-Authenticate", challenge(given)))
	s.respond(req, tx, res)
	if n >= maxAuthFailures {
		logger.SipLog.Warnw("Client flow closed: too many refused tokens", "edge", "client", "from", f.key)
		_ = f.conn.Close()
	}
}

// onRegister binds the token's user to this flow (RFC 3261 §10, RFC 5626 §6), or unbinds them (Expires 0). The To
// header is not believed: a client registers only the identity its token names.
func (s *Server) onRegister(req *sip.Request, tx sip.ServerTransaction) {
	f := s.flowOf(req)
	if f == nil {
		s.answer(req, tx, sip.StatusForbidden, "No flow")
		return
	}
	claims, user, ok := s.authenticate(req, tx, f)
	if !ok {
		return
	}
	asked, unregister := requestedLifetime(req)
	if unregister {
		s.mu.Lock()
		var dialogs []string
		b := s.bindings[user]
		was := b != nil && b.flow == f
		if was {
			dialogs = s.unbindLocked(b)
		}
		s.mu.Unlock()
		s.leave(dialogs)
		logger.SipLog.Infow("MC client signed out", "edge", "client", "user", logger.MaskIdentity(user),
			"was_registered", was, "calls_left", len(dialogs))
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("Expires", "0"))
		s.respond(req, tx, res)
		return
	}
	contact := req.Contact()
	if contact == nil || contact.Address.Host == "" {
		s.answer(req, tx, sip.StatusBadRequest, "No Contact")
		return
	}
	now := s.now()
	lifetime := s.cfg.RegisterMax
	if asked > 0 && asked < lifetime {
		lifetime = asked
	}
	if left := claims.Expiry.Sub(now); left < lifetime {
		lifetime = left
	}
	lifetime = lifetime.Truncate(time.Second)
	if lifetime < time.Second {
		s.unauthorized(req, tx, f, true, "token about to expire")
		return
	}

	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		s.answer(req, tx, sip.StatusServiceUnavailable, "Shutting down")
		return
	}
	if f.user != "" && f.user != user {
		s.mu.Unlock()
		logger.SipLog.Infow("Client REGISTER refused: flow bound to another user", "edge", "client",
			"user", logger.MaskIdentity(user), "from", f.key)
		s.answer(req, tx, sip.StatusForbidden, "Flow registered for another user")
		return
	}
	b := s.bindings[user]
	var replaced *binding
	var oldDialogs []string
	if b == nil || b.flow != f {
		if b == nil && len(s.bindings) >= s.cfg.MaxBindings {
			n := len(s.bindings)
			s.mu.Unlock()
			logger.SipLog.Warnw("Client REGISTER refused: registration limit", "edge", "client", "bindings", n)
			res := sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Too many registrations", nil)
			res.AppendHeader(sip.NewHeader("Retry-After", "60"))
			s.respond(req, tx, res)
			return
		}
		if b != nil { // the user again from a new flow (a phone that reconnected): the old flow goes
			replaced, oldDialogs = b, s.unbindLocked(b)
		}
		b = &binding{user: user, flow: f, dialogs: map[string]string{}, sip: map[string]*sipDialog{}}
		s.bindings[user] = b
		f.user = user
		s.setUnboundLocked(f, false)
	}
	renewal := b.timer != nil
	b.contact = contact.Address // each REGISTER refreshes it
	f.failures = 0
	b.expires = now.Add(lifetime)
	if b.timer != nil {
		b.timer.Stop()
	}
	b.timer = time.AfterFunc(lifetime, func() { s.expire(b) })
	s.users.RegisterFrom(directory.FromClient, user, lifetime)
	if !renewal && s.cfg.OnRegistration != nil {
		local, _ := netip.ParseAddrPort(f.conn.LocalAddr().String())
		remote, _ := netip.ParseAddrPort(f.conn.RemoteAddr().String())
		s.cfg.OnRegistration(user, netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()),
			netip.AddrPortFrom(local.Addr().Unmap(), local.Port()), true)
	}
	s.mu.Unlock()

	if replaced != nil {
		s.leave(oldDialogs)
		_ = replaced.flow.conn.Close()
	}
	secs := strconv.Itoa(int(lifetime / time.Second))
	if renewal {
		logger.SipLog.Debugw("MC client registration renewed", "edge", "client", "user", logger.MaskIdentity(user), "for", lifetime)
	} else {
		logger.SipLog.Infow("MC client registered", "edge", "client", "user", logger.MaskIdentity(user), "for", lifetime,
			"replaced_flow", replaced != nil)
	}

	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	ch := contact.Clone()
	ch.Params = ch.Params.Clone()
	ch.Params.Remove("expires")
	ch.Params.Add("expires", secs)
	res.AppendHeader(ch)
	res.AppendHeader(sip.NewHeader("Expires", secs))
	if ch.Params.Has("reg-id") { // RFC 5626 §6: outbound processing applied
		res.AppendHeader(sip.NewHeader("Require", "outbound"))
	}
	res.AppendHeader(sip.NewHeader("Flow-Timer", strconv.Itoa(int(s.cfg.FlowTimer/time.Second))))
	s.respond(req, tx, res)
	if !renewal { // signed in (or back after a lost flow): alerts in force first, then the running calls ring them in
		go func() {
			s.pendingAlerts(user)
			s.lateEntry(user, nil)
		}()
	}
}

// requestedLifetime is what a REGISTER asks for: the Contact's expires parameter, else the Expires header (RFC 3261
// §10.2.1.1); 0 when it asks for none (the server's maximum then). unregister is an explicit 0 (or Contact: *).
func requestedLifetime(req *sip.Request) (time.Duration, bool) {
	if c := req.Contact(); c != nil {
		if v, ok := c.Params.Get("expires"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				return time.Duration(n) * time.Second, n == 0
			}
		}
	}
	if h := req.GetHeader("Expires"); h != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(h.Value())); err == nil && n >= 0 {
			return time.Duration(n) * time.Second, n == 0
		}
	}
	return 0, false
}
