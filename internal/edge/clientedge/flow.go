// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// flow is one client's TLS connection: its outbound flow (RFC 5626 §3). Requests are believed only on the flow that
// holds the user's binding, and nothing is ever sent to a client except over its flow.
type flow struct {
	key  string     // the remote ip:port, as sipgo gives it in req.Source()
	ip   netip.Addr // the remote IP: where the client's media is expected from (UE traffic may be NATed at N6)
	conn *flowConn

	// guarded by Server.mu
	user     string // the MCPTT ID bound to this flow; "" until a REGISTER succeeds
	failures int    // refused authentications on this flow
	unbound  bool   // open without a registration: counted in Server.unbound
	unbinds  int    // how often it became unbound: a close timer acts only on its own spell
}

// errNoOutbound is every outbound attempt's error: the edge never connects to anyone.
var errNoOutbound = errors.New("client edge: no outbound connections")

// noDNS resolves nothing: a client-chosen Via host is never looked up.
var noDNS = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
	return nil, errNoOutbound
}}

// noOutboundTLS is sipgo's dialing TLS configuration: no TLS version satisfies it, so a handshake fails before the
// ClientHello is written (and should it ever get further, VerifyConnection refuses).
func noOutboundTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS12,
		VerifyConnection: func(tls.ConnectionState) error { return errNoOutbound },
	}
}

// flowConn is a TLS connection with an idle timeout (every read must come within idle: keep-alives count), a write
// timeout, a handshake timeout, and a close hook that ends the flow's binding.
type flowConn struct {
	*tls.Conn
	idle, write, handshake time.Duration
	onClose                func()

	handshakeOnce sync.Once
	handshakeErr  error
	closeOnce     sync.Once
}

func (c *flowConn) Read(b []byte) (int, error) {
	c.handshakeOnce.Do(func() {
		_ = c.Conn.SetDeadline(time.Now().Add(c.handshake))
		ctx, cancel := context.WithTimeout(context.Background(), c.handshake)
		defer cancel()
		c.handshakeErr = c.Conn.HandshakeContext(ctx)
		_ = c.Conn.SetDeadline(time.Time{})
	})
	if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}
	if err := c.Conn.SetReadDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Read(b)
	if err != nil && n == 0 {
		// sipgo forgets the flow as soon as a read fails, and a request it read just before then (a client that
		// writes and hangs up) would find no flow to answer on and dial the request's Via host instead: give those
		// requests time to take the flow first
		time.Sleep(closeGrace)
	}
	return n, err
}

// closeGrace is how long a failed read is held back, so the requests read before it still find their flow.
const closeGrace = 250 * time.Millisecond

func (c *flowConn) Write(b []byte) (int, error) {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(c.write)); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (c *flowConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// listener accepts TCP connections, refuses those beyond the flow limit, and hands sipgo each one as a flowConn
// whose TLS handshake runs on sipgo's reading goroutine (a slow client never blocks Accept).
type listener struct {
	net.Listener
	srv *Server
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		fc, ok := l.srv.openFlow(raw)
		if !ok {
			_ = raw.Close()
			continue
		}
		return fc, nil
	}
}
