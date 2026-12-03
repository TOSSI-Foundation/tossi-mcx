// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// tossi-mcx is TossiCore MCX: the mission-critical services (MCPTT, MCData, MCVideo) of TossiCore.
//
// It serves the IMS-facing SIP edge (behind the S-CSCF) always and, when configured, TossiCore MCX's own client
// access for the MCX app: the IdMS (OIDC code + PKCE over HTTPS) and the client SIP edge (SIP over TLS, Bearer
// tokens). Both edges share one user directory, one call manager and one set of groups.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/mcdata"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/n5"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/TOSSI-Foundation/tossi-mcx/factory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/edge/clientedge"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/edge/sipedge"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/gms"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/netx"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/routing"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
	"github.com/emiago/sipgo/sip"
	"go.uber.org/zap/zapcore"
)

// version is set at build time: -ldflags "-X main.version=0.1.0"
var version = "dev"

// The IdMS's HTTP limits: a slow or oversized client is cut off.
const (
	idmsReadHeaderTimeout = 5 * time.Second
	idmsReadTimeout       = 10 * time.Second
	idmsWriteTimeout      = 15 * time.Second
	idmsIdleTimeout       = 60 * time.Second
	idmsMaxHeaderBytes    = 16 << 10
	idmsShutdownTimeout   = 5 * time.Second
)

func main() {
	cfgPath := flag.String("cfg", "/etc/mcx/mcxcfg.yaml", "configuration file")
	flag.Parse()
	// sipgo's SIPDebug logs every SIP message whole, and the client access's REGISTERs and INVITEs carry Bearer
	// tokens: it is off, and nothing in the configuration turns it on (the client edge also refuses to start with it).
	sip.SIPDebug = false
	tossilog.LogStart(logger.AppLog, "MCX")

	cfg, err := factory.Load(*cfgPath)
	if err != nil {
		logger.CfgLog.Fatalw("Configuration not usable", "error", err)
	}
	if lvl, err := zapcore.ParseLevel(cfg.Logger.Level); err == nil {
		logger.SetLevel(lvl)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		stop()
		logger.AppLog.Fatalw("TossiCore MCX stopped", "error", err)
	}
	logger.AppLog.Infow("TossiCore MCX stopped")
}

// run serves cfg until ctx ends or one part fails (then every part stops); it returns once all have stopped, with the
// failure if there was one.
func run(ctx context.Context, cfg *factory.Config) error {
	c := cfg.Configuration
	table := routing.NewTable(c.Domain, c.Psi.Mcptt, c.Psi.Mcdata, c.Psi.Mcvideo)
	users := directory.NewStore()
	groups, err := loadGroups(c)
	if err != nil {
		return fmt.Errorf("groups not usable: %w", err)
	}
	pool, err := relay.NewPool(c.MediaBind(), c.Media.PortMin, c.Media.PortMax)
	if err != nil {
		return fmt.Errorf("media ports not usable: %w", err)
	}
	affiliations := directory.NewAffiliations() // what each app says it listens to: group calls invite only those
	af, err := newAF(c)
	if err != nil {
		return err
	}
	if af != nil {
		defer af.Close() // after the calls (deferred later, so closed first): their app sessions are deleted first
	}
	calls := session.NewManager(session.Config{Address: netip.MustParseAddr(c.Address), Floor: arbiter.DefaultConfig(),
		Listens: affiliations.Listens, OnMedia: mediaQoS(af, c.MediaBind())},
		groups, users, pool)
	// closed after both edges stopped: their calls are left by then
	defer calls.Close()
	trusted, _ := c.Sip.TrustedPrefixes() // checked by Load already
	if len(trusted) == 0 {
		logger.CfgLog.Warnw("configuration.sip.trusted is empty: SIP requests from any address are believed (tests only)")
	}
	ims, err := sipedge.New(sipedge.Config{
		UserAgent: "TossiCore-MCX/" + version,
		Contact:   "sip:" + c.Psi.Mcptt + "@" + net.JoinHostPort(c.Address, strconv.Itoa(c.Sip.Port)),
		Trusted:   trusted,
	}, table, users, calls)
	if err != nil {
		return fmt.Errorf("SIP server not created: %w", err)
	}

	// the IdMS and the client edge: their files are read and their ports taken before anything serves, so a bad
	// key or a port in use stops the start at once
	var (
		idmsServer *http.Server
		idmsLn     net.Listener
		client     *clientedge.Server
		clientLn   net.Listener
		files      *mcdata.Files
		data       *mcdata.Service // set before anything serves; wakeData reads it after
	)
	// an app that registers gets the messages that waited for it, a moment after its 200 OK
	wakeData := func(user string) {
		if data != nil {
			time.AfterFunc(time.Second, func() { data.Wake(user) })
		}
	}
	closeListeners := func() {
		for _, l := range []net.Listener{idmsLn, clientLn} {
			if l != nil {
				_ = l.Close()
			}
		}
	}
	if c.IdMS != nil {
		im, tlsCfg, err := newIdMS(c)
		if err != nil {
			return err
		}
		if d := c.MCData; d != nil && d.FilesDir != "" {
			if files, err = mcdata.OpenFiles(mcdata.FilesConfig{Dir: d.FilesDir, PublicURL: origin(c.IdMS.Issuer),
				MaxFile: d.MaxFileBytes, Quota: d.FilesQuota, TTL: d.FileTTL}); err != nil {
				return err
			}
		}
		idmsServer = &http.Server{
			Handler:           appHandler(im, groups, files), // the IdMS under the issuer's path, the GMS under /gms, files
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: idmsReadHeaderTimeout,
			ReadTimeout:       idmsReadTimeout,
			WriteTimeout:      idmsWriteTimeout,
			IdleTimeout:       idmsIdleTimeout,
			MaxHeaderBytes:    idmsMaxHeaderBytes,
			ErrorLog:          log.New(httpErrorLog{}, "", 0),
		}
		// phones connect here: a small MSS keeps their segments inside the RAN and GTP-U tunnel (internal/netx)
		if idmsLn, err = netx.Listen(ctx, c.IdMS.Listen, c.AppTCPMSS()); err != nil {
			return fmt.Errorf("IdMS: %w", err)
		}
		if ca := c.ClientAccess; ca != nil {
			if client, err = newClientEdge(c, im.Verifier(), users, calls, groups, affiliations, af, wakeData); err != nil {
				closeListeners()
				return err
			}
			calls.SetOnRemoved(client.Removed) // a call the session layer ends: its app members get a BYE
			if d := c.MCData; d != nil {
				data = mcdata.NewService(mcdata.Config{Groups: groups, KnownUser: im.HasUser, Files: files,
					MaxSDSBytes: d.MaxSDSBytes, Outbox: mcdata.OutboxConfig{PerUser: d.QueuePerUser, TTL: d.MessageTTL}}, client)
				defer data.Close()
				client.SetData(data)
			}
			if clientLn, err = netx.Listen(ctx, net.JoinHostPort(ca.Bind, strconv.Itoa(ca.Port)), c.AppTCPMSS()); err != nil {
				closeListeners()
				return fmt.Errorf("client SIP edge: %w", err)
			}
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.GroupsFile != "" {
		go watchGroups(ctx, c.GroupsFile, groups)
	}
	if files != nil {
		go func() { // expired files are deleted once an hour
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					files.Sweep()
				}
			}
		}()
	}
	// sign-ins that ended without a sign-out (a phone switched off) are removed once a minute
	go users.RunSweeper(ctx, time.Minute, func(n int) {
		logger.AppLog.Infow("Ended sign-ins removed", "count", n)
	})
	tossilog.StartStatus(logger.AppLog, "MCX", func() []any {
		n, members := calls.Stats()
		return []any{"users_signed_in", users.Count(), "group_calls", n, "in_calls", members}
	})

	type stopped struct {
		part string
		err  error
	}
	done := make(chan stopped, 3)
	parts := 0
	serve := func(part string, f func() error) {
		parts++
		go func() { done <- stopped{part, f()} }()
	}
	sipAddr := net.JoinHostPort(c.Sip.Bind, strconv.Itoa(c.Sip.Port))
	serve("IMS SIP edge", func() error { return ims.Serve(ctx, c.Sip.Transport, sipAddr) })
	ready := []any{"sip", c.Sip.Transport + "://" + sipAddr, "domain", c.Domain,
		"mcptt", "sip:" + c.Psi.Mcptt + "@" + c.Domain, "groups", groups.Count(),
		"media", fmt.Sprintf("%s:%d-%d", c.MediaBind(), c.Media.PortMin, c.Media.PortMax)}
	if client != nil {
		serve("client SIP edge", func() error { return client.Serve(ctx, clientLn) })
		ready = append(ready, "client_sip", "tls://"+clientLn.Addr().String())
	}
	if idmsServer != nil {
		serve("IdMS", func() error {
			if err := idmsServer.ServeTLS(idmsLn, "", ""); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
		go func() {
			<-ctx.Done()
			sctx, scancel := context.WithTimeout(context.Background(), idmsShutdownTimeout)
			defer scancel()
			if err := idmsServer.Shutdown(sctx); err != nil {
				_ = idmsServer.Close()
			}
		}()
		logger.AppLog.Infow("IdMS listening", "addr", idmsLn.Addr().String(), "issuer", c.IdMS.Issuer, "transport", "TLS 1.3",
			"tcp_mss", c.AppTCPMSS())
		ready = append(ready, "idms", c.IdMS.Issuer)
	}
	tossilog.LogReady(logger.AppLog, "MCX", ready...)

	var failure error
	for range parts {
		s := <-done
		if ctx.Err() == nil { // a part stopped by itself: the others stop too
			if s.err == nil {
				s.err = errors.New("stopped")
			}
			failure = fmt.Errorf("%s: %w", s.part, s.err)
			cancel()
		}
	}
	return failure
}

// newIdMS reads the IdMS's signing key, users and certificate and makes it, with the TLS configuration its HTTPS
// listener uses (TLS 1.3 only).
func newIdMS(c factory.Configuration) (*idms.IdMS, *tls.Config, error) {
	im := c.IdMS
	key, err := idms.LoadSigningKey(im.SigningKeyFile)
	if err != nil {
		return nil, nil, err
	}
	clients := make([]idms.Client, len(im.Clients))
	for n, cl := range im.Clients {
		clients[n] = idms.Client{ID: cl.ClientID, RedirectURI: cl.RedirectURI}
	}
	i, err := idms.New(idms.Config{
		Issuer: im.Issuer, Audience: im.Audience, SigningKey: key, KeyID: im.KeyID,
		Clients: clients, UsersFile: im.UsersFile, TokenLifetime: im.TokenLifetime,
		RefreshFile: im.RefreshTokensFile(), RefreshLifetime: im.RefreshLifetime, RefreshMaxLifetime: im.RefreshMaxLifetime,
		// its lines mask usernames and MCPTT IDs and never carry passwords, codes or tokens
		Logf: func(format string, args ...any) { logger.AppLog.Infof(format, args...) },
	})
	if err != nil {
		return nil, nil, err
	}
	certFile, keyFile := im.TLSFiles(c.ClientAccess)
	tlsCfg, err := tlscert.ServerTLSConfig(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("IdMS: %w", err)
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	logger.CfgLog.Infow("IdMS configured", "issuer", im.Issuer, "users", i.UserCount(), "clients", len(clients),
		"token_lifetime", im.TokenLifetime, "refresh_file", im.RefreshTokensFile())
	return i, tlsCfg, nil
}

// newClientEdge makes the client SIP edge on the shared directory, call manager and groups, its tokens checked by v.
func newClientEdge(c factory.Configuration, v clientedge.TokenVerifier, users *directory.Store, calls *session.Manager,
	groups *directory.Groups, affiliations *directory.Affiliations, af *n5.AF, onUp func(user string)) (*clientedge.Server, error) {
	ca := c.ClientAccess
	tlsCfg, err := tlscert.ServerTLSConfig(ca.CertFile, ca.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("client SIP edge: %w", err)
	}
	srv, err := clientedge.New(clientedge.Config{
		Bind: ca.Bind, Port: ca.Port, TLS: tlsCfg,
		Domain: c.Domain, PSI: c.Psi.Mcptt, DataPSI: dataPSI(c), VideoPSI: c.Psi.Mcvideo, UserAgent: "TossiCore-MCX/" + version,
		MaxBindings: ca.MaxBindings, FlowTimer: ca.FlowTimer, Affiliations: affiliations,
		OnRegistration: onRegistration(signallingQoS(af), onUp), AllowClearMedia: ca.AllowClearMedia,
	}, v, users, calls, groups)
	if err != nil {
		return nil, err
	}
	return srv, nil
}

// httpErrorLog takes net/http's own error lines (TLS handshake failures, bad requests): debug level, one line each.
// They name the peer address and the error only, never a request's content.
type httpErrorLog struct{}

func (httpErrorLog) Write(p []byte) (int, error) {
	logger.AppLog.Debugw("IdMS HTTP", "error", strings.TrimSpace(string(p)))
	return len(p), nil
}

// loadGroups is the groups the server starts with: the groups file when configured (made from the configuration's
// groups on the first start), else the configuration's groups.
func loadGroups(c factory.Configuration) (*directory.Groups, error) {
	if c.GroupsFile == "" {
		return directory.NewGroups(c.DirectoryGroups()) // checked by Load already
	}
	if _, err := os.Stat(c.GroupsFile); errors.Is(err, os.ErrNotExist) {
		if err := directory.SaveGroupsFile(c.GroupsFile, c.DirectoryGroups()); err != nil {
			return nil, fmt.Errorf("groups file %s not created: %w", c.GroupsFile, err)
		}
		logger.CfgLog.Infow("Groups file created from the configuration", "file", c.GroupsFile, "groups", len(c.Groups))
	}
	list, err := directory.LoadGroupsFile(c.GroupsFile)
	if err != nil {
		return nil, err
	}
	logger.CfgLog.Infow("Groups from the groups file", "file", c.GroupsFile, "groups", len(list))
	return directory.NewGroups(list)
}

// groupsCheckEvery is how often the groups file is looked at: a change is served within this time.
const groupsCheckEvery = 2 * time.Second

// watchGroups reads the groups file again whenever it changes and swaps the new list in. A file that does not load
// is refused (logged once per version) and the groups stay as they were.
func watchGroups(ctx context.Context, path string, groups *directory.Groups) {
	stamp := func() (time.Time, int64, bool) {
		st, err := os.Stat(path)
		if err != nil {
			return time.Time{}, 0, false
		}
		return st.ModTime(), st.Size(), true
	}
	lastMod, lastSize, _ := stamp()
	t := time.NewTicker(groupsCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		mod, size, ok := stamp()
		if !ok || (mod.Equal(lastMod) && size == lastSize) {
			continue
		}
		lastMod, lastSize = mod, size
		list, err := directory.LoadGroupsFile(path)
		if err == nil {
			err = groups.Replace(list)
		}
		if err != nil {
			logger.CfgLog.Warnw("Groups file refused: the groups stay as they were", "file", path, "error", err)
			continue
		}
		logger.CfgLog.Infow("Groups reloaded", "file", path, "groups", groups.Count())
	}
}

// appHandler is what the app's HTTPS port serves: the IdMS (sign-in, tokens) under its issuer's path and the group
// list (internal/gms) under /gms, both behind TLS and the IdMS's tokens.
// dataPSI is the MCData PSI's user part when MCData is on, else "" (MESSAGEs to it get 404).
func dataPSI(c factory.Configuration) string {
	if c.MCData == nil {
		return ""
	}
	return c.Psi.Mcdata
}

// onRegistration tells each registration to the signalling QoS (when on) and, when it comes up, to onUp.
func onRegistration(qos func(string, netip.AddrPort, netip.AddrPort, bool), onUp func(string)) func(string, netip.AddrPort, netip.AddrPort, bool) {
	return func(user string, client, server netip.AddrPort, up bool) {
		if qos != nil {
			qos(user, client, server, up)
		}
		if up && onUp != nil {
			onUp(user)
		}
	}
}

// origin is the scheme://host[:port] of an https URL (the IdMS issuer): where the content server's files are.
func origin(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func appHandler(im *idms.IdMS, groups *directory.Groups, files *mcdata.Files) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/gms/", gms.Handler("/gms", im.Verifier(), groups))
	if files != nil {
		mux.Handle(mcdata.FilesPath+"/", files.Handler(im.Verifier()))
		mux.Handle(mcdata.FilesPath, files.Handler(im.Verifier()))
	}
	mux.Handle("/", im.Handler()) // every route under the issuer's path; anything else is 404
	return mux
}

// newAF makes the N5 AF (mission critical QoS for the apps) and serves the PCF's notifications, when configured.
func newAF(c factory.Configuration) (*n5.AF, error) {
	n := c.N5
	if n == nil {
		return nil, nil
	}
	af, err := n5.New(n5.Config{PCF: n.PCF, Insecure: n.Insecure, CAFile: n.CA, DNN: n.DNN, NotifURI: n.NotifURI,
		VoiceKbps: n.VoiceKbps, SigKbps: n.SigKbps, VideoKbps: n.VideoKbps})
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", n.NotifListen)
	if err != nil {
		af.Close()
		return nil, fmt.Errorf("N5 notifications: %w", err)
	}
	srv := &http.Server{Handler: n5.NotifyHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(httpErrorLog{}, "", 0)}
	go func() { _ = srv.Serve(l) }()
	logger.CfgLog.Infow("N5 AF configured: mission critical QoS for the apps", "pcf", n.PCF, "notifications", n.NotifListen)
	return af, nil
}

// mediaQoS turns the session layer's media events of app members (client edge dialogs) into N5 requests.
func mediaQoS(af *n5.AF, server netip.Addr) func(session.MediaEvent) {
	if af == nil {
		return nil
	}
	return func(e session.MediaEvent) {
		if !strings.HasPrefix(e.Dialog, "client:") { // IMS members: the P-CSCF asks for their QoS (Rx/N5 via setu)
			return
		}
		if !e.Up {
			af.Post(n5.Event{Key: e.Dialog})
			return
		}
		af.Post(n5.Event{Key: e.Dialog, Up: true, User: e.User, UE: e.UE, Server: server, Video: e.Video,
			UERtp: e.UERtp, UEFloor: e.UEFloor, ServerRtp: e.ServerRtp, ServerFloor: e.ServerFloor})
	}
}

// signallingQoS turns the client edge's registrations into N5 requests for the apps' SIP signalling.
func signallingQoS(af *n5.AF) func(string, netip.AddrPort, netip.AddrPort, bool) {
	if af == nil {
		return nil
	}
	return func(user string, client, server netip.AddrPort, up bool) {
		key := "reg:" + user
		if !up {
			af.Post(n5.Event{Key: key})
			return
		}
		af.Post(n5.Event{Key: key, Up: true, User: user, UE: client.Addr(), Server: server.Addr(),
			UEPort: int(client.Port()), ServerPort: int(server.Port()), Signalling: true})
	}
}
