// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package clientedge is TossiCore MCX's own SIP access for MC clients (TS 23.280 §10: the MC service provider's own
// SIP core). An Android app cannot use the phone's IMS APN or SIM AKA, so it reaches TossiCore MCX over the internet
// DNN: SIP over TLS 1.3, one outbound flow per client (RFC 5626 style: CRLF CRLF keep-alives answered with CRLF,
// nothing ever sent except over the client's own flow), every REGISTER and INVITE authorised by the IdMS's access
// token (Authorization: Bearer, RFC 8898). The caller of every request is the token's MCPTT ID, never From or
// P-Asserted-Identity; an INVITE is taken only on the flow holding that user's live registration. The IMS-facing
// edge (internal/edge/sipedge) is separate and unchanged.
package clientedge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/edge/sipedge"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// Config is how the client edge listens and what it allows. Zero values take the defaults below.
type Config struct {
	Bind string      // address to listen on: "0.0.0.0" or "192.0.2.10"
	Port int         // 5071
	TLS  *tls.Config // the server certificate (tlscert.ServerTLSConfig); TLS 1.3 is enforced whatever it says

	Domain    string // ims.mnc001.mcc001.3gppnetwork.org: the MCPTT PSI's host
	PSI       string // the MCPTT PSI's user part: "mcptt" (the Request-URI of a group call INVITE: sip:mcptt@<domain>)
	DataPSI   string // the MCData PSI's user part: "mcdata" (where MCData MESSAGEs go); "" = no MCData (SetData)
	VideoPSI  string // the MCVideo PSI's user part: "mcvideo" (video calls are INVITEs to it); "" = no MCVideo
	UserAgent string // the name in answers: TossiCore-MCX/0.1.0

	MaxBindings int           // registered clients at once (default 1000)
	RegisterMax time.Duration // the longest a registration lasts (default 1 h); the token's exp cuts it shorter

	MaxFlows        int           // TLS connections at once, registered or not (default 2 * MaxBindings)
	MaxMessageBytes int           // the largest SIP message taken (default 16 KiB); a bigger one closes the flow
	FlowTimer       time.Duration // RFC 5626 Flow-Timer told to clients: send a CRLF CRLF keep-alive this often (default 120 s)
	IdleTimeout     time.Duration // a flow silent this long is closed (default 1.5 * FlowTimer)
	RegisterWithin  time.Duration // a flow with no registration this long after connecting (or after its registration ended) is closed (default 30 s)
	// MaxUnboundPerIP is how many flows without a registration one IP address may hold at once (default 32): one host
	// cannot fill MaxFlows with idle connections and lock every other client out. UEs behind one N6 NAT share it.
	MaxUnboundPerIP int

	// Affiliations, when set, keeps the groups each client says it listens to (PUBLISH, publish.go); the session
	// layer's Listens reads it. nil: PUBLISH is answered 501.
	Affiliations *directory.Affiliations

	// OnRegistration, when set, is told each app registering (up) and leaving (down), with its TLS flow's two ends,
	// for mission critical QoS of its signalling (internal/n5). It must not block.
	OnRegistration func(user string, client, server netip.AddrPort, up bool)

	// AllowClearMedia lets an app join with voice and floor control in the clear. Off (the default): an offer
	// without SRTP keys is refused 488, as every app of ours sends them.
	AllowClearMedia bool
}

// Defaults.
const (
	DefaultMaxBindings     = 1000
	DefaultRegisterMax     = time.Hour
	DefaultMaxMessageBytes = 16 << 10
	DefaultFlowTimer       = 120 * time.Second
	DefaultRegisterWithin  = 30 * time.Second
	DefaultMaxUnboundPerIP = 32

	handshakeTimeout     = 10 * time.Second
	writeTimeout         = 10 * time.Second
	maxAuthFailures      = 5  // refused tokens on one flow before it is closed
	maxDialogsPerBinding = 16 // calls one client may hold at once
)

// Server is the client SIP edge.
type Server struct {
	cfg    Config
	v      TokenVerifier
	users  *directory.Store
	calls  Calls
	groups *directory.Groups
	data   DataService // SetData; nil: no MCData
	ua     *sipgo.UserAgent
	srv    *sipgo.Server
	client *sipgo.Client // the edge's own requests to clients, over their flows only (outbound.go)
	now    func() time.Time

	mu       sync.Mutex
	flows    map[string]*flow    // remote ip:port -> its flow
	bindings map[string]*binding // MCPTT ID -> its registration
	unbound  map[netip.Addr]int  // remote IP -> its open flows without a registration
	// group -> who raised it -> the emergency alert in force (until cancelled, or alertTTL old): a member who signs in
	// later still gets it (an alert is not lost because a phone was off or rebooting)
	alerts   map[string]map[string]liveAlert
	stopping bool
	stopOnce sync.Once
}

// New makes the client edge. v checks access tokens; users is where registered users are marked signed in (source
// directory.FromClient, so an IMS-side sign-in of the same user is left alone); calls runs the group calls
// (session.Manager); groups, if not nil, refuses a join to an unknown group or by a non-member before any media port
// is taken (the session layer checks again). It refuses to start while sip.SIPDebug is on.
// Calls is the session layer as this edge uses it: chat joins and invited members' joins (Join), the calls that invite
// people (Initiate), and leaving (Leave). session.Manager is one.
type Calls interface {
	sipedge.Calls
	Initiate(session.JoinRequest) (session.Initiated, error)
	HungUp(dialog string) bool                                // Leave, the user having hung up themselves
	NotTaken(call, user string, declined bool)                // an invitation not taken (486 not now, 603 not this call)
	LateEntry(user string, only []string) []session.Initiated // the running calls to ring a free user into
	EndEmergency(group string)                                // the group's emergency call becomes a normal call
}

func New(cfg Config, v TokenVerifier, users *directory.Store, calls Calls, groups *directory.Groups) (*Server, error) {
	if v == nil || users == nil || calls == nil {
		return nil, errors.New("client edge: a token verifier, the user store and the call manager are needed")
	}
	if sip.SIPDebug {
		// sipgo would log every message whole: REGISTERs and INVITEs carry access tokens
		return nil, errors.New("client edge: sip.SIPDebug is on: it would log Bearer tokens")
	}
	if cfg.TLS == nil || (len(cfg.TLS.Certificates) == 0 && cfg.TLS.GetCertificate == nil) {
		return nil, errors.New("client edge: no TLS certificate")
	}
	if cfg.Domain == "" || cfg.PSI == "" {
		return nil, errors.New("client edge: the domain and the MCPTT PSI are needed")
	}
	cfg.TLS = cfg.TLS.Clone()
	cfg.TLS.MinVersion = tls.VersionTLS13
	if cfg.UserAgent == "" {
		cfg.UserAgent = "TossiCore-MCX"
	}
	if cfg.MaxBindings <= 0 {
		cfg.MaxBindings = DefaultMaxBindings
	}
	if cfg.RegisterMax <= 0 {
		cfg.RegisterMax = DefaultRegisterMax
	}
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = 2 * cfg.MaxBindings
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.FlowTimer <= 0 {
		cfg.FlowTimer = DefaultFlowTimer
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = cfg.FlowTimer * 3 / 2
	}
	if cfg.RegisterWithin <= 0 {
		cfg.RegisterWithin = DefaultRegisterWithin
	}
	if cfg.MaxUnboundPerIP <= 0 {
		cfg.MaxUnboundPerIP = DefaultMaxUnboundPerIP
	}

	parser := sip.NewParser()
	parser.MaxMessageLength = cfg.MaxMessageBytes
	quiet := slog.New(slog.DiscardHandler) // sipgo logs raw messages on parse errors: they carry access tokens
	ua, err := sipgo.NewUA(
		sipgo.WithUserAgent(cfg.UserAgent),
		sipgo.WithUserAgentParser(parser),
		// the edge never opens a connection to a client. sipgo would, though, when a request's flow closed before
		// its transaction took the flow (a client that writes and hangs up at once): it then dials the request's Via
		// host, which the client chose. So no DNS for it, and a TLS configuration that fails before sending a byte.
		sipgo.WithUserAgentDNSResolver(noDNS),
		sipgo.WithUserAgenTLSConfig(noOutboundTLS()),
		sipgo.WithUserAgentTransportLayerOptions(sip.WithTransportLayerLogger(quiet)),
		sipgo.WithUserAgentTransactionLayerOptions(sip.WithTransactionLayerLogger(quiet)),
	)
	if err != nil {
		return nil, fmt.Errorf("SIP user agent: %w", err)
	}
	srv, err := sipgo.NewServer(ua, sipgo.WithServerLogger(quiet))
	if err != nil {
		return nil, fmt.Errorf("SIP server: %w", err)
	}
	client, err := sipgo.NewClient(ua, sipgo.WithClientLogger(quiet))
	if err != nil {
		return nil, fmt.Errorf("SIP client: %w", err)
	}
	s := &Server{
		cfg: cfg, v: v, users: users, calls: calls, groups: groups, ua: ua, srv: srv, client: client, now: time.Now,
		flows: map[string]*flow{}, bindings: map[string]*binding{}, unbound: map[netip.Addr]int{},
		alerts: map[string]map[string]liveAlert{},
	}
	srv.OnRegister(s.onRegister)
	srv.OnInvite(s.onInvite)
	srv.OnAck(func(*sip.Request, sip.ServerTransaction) {}) // the 200 OK was taken: nothing to do
	srv.OnBye(s.onBye)
	srv.OnOptions(s.onOptions)
	srv.OnMessage(s.onMessage)
	srv.OnPublish(s.onPublish)
	srv.OnCancel(func(req *sip.Request, tx sip.ServerTransaction) { // a CANCEL of a live INVITE never reaches here
		s.answer(req, tx, sip.StatusCallTransactionDoesNotExists, "Call/Transaction Does Not Exist")
	})
	srv.OnNoRoute(func(req *sip.Request, tx sip.ServerTransaction) {
		res := sip.NewResponseFromRequest(req, sip.StatusMethodNotAllowed, "Method Not Allowed", nil)
		res.AppendHeader(sip.NewHeader("Allow", allow))
		s.respond(req, tx, res)
	})
	return s, nil
}

// allow is the methods served.
const allow = "REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS, MESSAGE, PUBLISH"

// ListenAndServe listens on Bind:Port and serves until ctx ends, then closes every flow, ends every registration and
// the calls held on them, and returns nil.
func (s *Server) ListenAndServe(ctx context.Context) error {
	l, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Bind, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		return fmt.Errorf("client edge: %w", err)
	}
	return s.Serve(ctx, l)
}

// Serve serves the TCP listener l (TLS runs on top) until ctx ends; as ListenAndServe.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	logger.SipLog.Infow("Client SIP edge listening", "edge", "client", "addr", l.Addr().String(), "transport", "TLS 1.3")
	errc := make(chan error, 1)
	go func() { errc <- s.srv.ServeTLS(&listener{Listener: l, srv: s}) }()
	select {
	case <-ctx.Done():
		_ = l.Close()
		s.stop()
		<-errc
		logger.SipLog.Infow("Client SIP edge stopped", "edge", "client")
		return nil
	case err := <-errc:
		_ = l.Close()
		s.stop()
		return fmt.Errorf("client edge: %w", err)
	}
}

// stop ends every registration (and the calls on them) and closes every flow.
func (s *Server) stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopping = true
		var dialogs []string
		for _, b := range s.bindings {
			dialogs = append(dialogs, s.unbindLocked(b)...)
		}
		flows := make([]*flow, 0, len(s.flows))
		for _, f := range s.flows {
			flows = append(flows, f)
		}
		s.mu.Unlock()
		s.leave(dialogs)
		for _, f := range flows {
			_ = f.conn.Close()
		}
		_ = s.ua.Close()
	})
}

// openFlow takes a new TCP connection: refused beyond MaxFlows or when stopping, else wrapped for TLS and tracked.
func (s *Server) openFlow(raw net.Conn) (*flowConn, bool) {
	ap, err := netip.ParseAddrPort(raw.RemoteAddr().String())
	if err != nil {
		return nil, false
	}
	key := raw.RemoteAddr().String()
	f := &flow{key: key, ip: ap.Addr().Unmap()}
	fc := &flowConn{
		Conn: tls.Server(raw, s.cfg.TLS), idle: s.cfg.IdleTimeout, write: writeTimeout, handshake: handshakeTimeout,
		onClose: func() { s.flowClosed(f) },
	}
	f.conn = fc

	s.mu.Lock()
	if s.stopping || len(s.flows) >= s.cfg.MaxFlows {
		n := len(s.flows)
		s.mu.Unlock()
		logger.SipLog.Warnw("Client connection refused: flow limit", "edge", "client", "from", key, "flows", n)
		return nil, false
	}
	if n := s.unbound[f.ip]; n >= s.cfg.MaxUnboundPerIP {
		s.mu.Unlock()
		logger.SipLog.Warnw("Client connection refused: too many unregistered flows from one address", "edge", "client",
			"from", key, "unregistered", n)
		return nil, false
	}
	if old := s.flows[key]; old != nil { // the same ip:port again: the old one is gone
		defer old.conn.Close()
	}
	s.flows[key] = f
	s.setUnboundLocked(f, true)
	s.mu.Unlock()
	logger.SipLog.Debugw("Client flow opened", "edge", "client", "from", key)
	return fc, true
}

// setUnboundLocked marks f as holding no registration (counted against its IP, and closed unless it registers within
// RegisterWithin) or as bound. s.mu must be held.
func (s *Server) setUnboundLocked(f *flow, unbound bool) {
	if f.unbound == unbound {
		return
	}
	f.unbound = unbound
	if !unbound {
		if s.unbound[f.ip]--; s.unbound[f.ip] <= 0 {
			delete(s.unbound, f.ip)
		}
		return
	}
	s.unbound[f.ip]++
	f.unbinds++
	n := f.unbinds
	time.AfterFunc(s.cfg.RegisterWithin, func() {
		s.mu.Lock()
		idle := s.flows[f.key] == f && f.unbound && f.unbinds == n
		s.mu.Unlock()
		if idle {
			logger.SipLog.Infow("Client flow closed: no registration", "edge", "client", "from", f.key)
			_ = f.conn.Close()
		}
	})
}

// flowClosed forgets a closed flow and ends the registration and calls it held.
func (s *Server) flowClosed(f *flow) {
	s.mu.Lock()
	if s.flows[f.key] == f {
		delete(s.flows, f.key)
	}
	var dialogs []string
	user := f.user
	if b := s.bindings[user]; b != nil && b.flow == f {
		dialogs = s.unbindLocked(b)
	}
	s.setUnboundLocked(f, false) // a closed flow counts no more
	s.mu.Unlock()
	s.leave(dialogs)
	if user != "" {
		logger.SipLog.Infow("Client flow closed: registration ended", "edge", "client", "user", logger.MaskIdentity(user),
			"calls_left", len(dialogs))
	} else {
		logger.SipLog.Debugw("Client flow closed", "edge", "client", "from", f.key)
	}
}

// flowOf is the flow a request came on (nil if it closed meanwhile).
func (s *Server) flowOf(req *sip.Request) *flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flows[req.Source()]
}

// leave ends the calls of dialogs (a registration that ended takes its calls with it).
func (s *Server) leave(dialogs []string) {
	for _, d := range dialogs {
		s.calls.Leave(d)
	}
}

// contact is the edge's own Contact for answers: the address the client reached it at.
func (s *Server) contact(f *flow) string {
	return "<sip:" + s.cfg.PSI + "@" + f.conn.LocalAddr().String() + ";transport=tls>"
}

func (s *Server) onOptions(req *sip.Request, tx sip.ServerTransaction) {
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	res.AppendHeader(sip.NewHeader("Allow", allow))
	s.respond(req, tx, res)
}

func (s *Server) answer(req *sip.Request, tx sip.ServerTransaction, code int, reason string) {
	s.respond(req, tx, sip.NewResponseFromRequest(req, code, reason, nil))
}

func (s *Server) respond(req *sip.Request, tx sip.ServerTransaction, res *sip.Response) {
	if err := tx.Respond(res); err != nil {
		logger.SipLog.Warnw("Answer not sent", "edge", "client", "method", req.Method, "status", res.StatusCode, "error", err)
	}
}
