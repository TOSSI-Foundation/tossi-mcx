// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// sipgo's dialing TLS configuration must fail before the ClientHello goes out, and its resolver must look up nothing.
func TestNoOutboundTLSWritesNothing(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan int64, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- -1
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg := noOutboundTLS()
	cfg.ServerName = "127.0.0.1" // as sipgo sets it
	err = tls.Client(raw, cfg).HandshakeContext(context.Background())
	raw.Close()
	if err == nil {
		t.Fatal("an outbound TLS handshake succeeded")
	}
	if n := <-got; n != 0 {
		t.Fatalf("the outbound handshake sent %d bytes", n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if addrs, err := noDNS.LookupHost(ctx, "attacker.example"); err == nil {
		t.Fatalf("a Via host was resolved: %v", addrs)
	}
}

// One address cannot hold more than MaxUnboundPerIP flows without a registration: idle connections from one host
// must not fill MaxFlows and lock everyone else out. A registered flow does not count.
func TestUnregisteredFlowsPerAddressLimited(t *testing.T) {
	e := start(t, func(c *Config) { c.MaxUnboundPerIP = 2 })
	a, _ := e.dial(t), e.dial(t)
	if conn, err := e.tryDial(); err == nil {
		conn.Close()
		t.Fatal("a third unregistered flow from one address was taken")
	}
	if res := a.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	c := e.dial(t) // a registered: one unbound flow left, room for one more
	if conn, err := e.tryDial(); err == nil {
		conn.Close()
		t.Fatal("a third unregistered flow was taken after one registered")
	}
	if res := c.register("bob", 600); res.status != 200 {
		t.Fatalf("REGISTER on the new flow: %d", res.status)
	}
	if res := a.register("alice", 0); res.status != 200 { // signed out: a counts again
		t.Fatalf("Expires 0: %d", res.status)
	}
	if conn, err := e.tryDial(); err == nil {
		conn.Close()
		t.Fatal("a flow was taken although the address holds two unregistered ones again")
	}
}

// A flow whose registration ended (Expires 0, or expiry) must register again within RegisterWithin, as a new one
// must: an ended binding does not keep an idle flow open for ever.
func TestAFlowWhoseRegistrationEndedIsClosed(t *testing.T) {
	e := start(t, func(c *Config) { c.RegisterWithin = 600 * time.Millisecond })
	c := e.dial(t)
	if res := c.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	time.Sleep(900 * time.Millisecond) // past RegisterWithin of the connect: a registered flow stays
	if res := c.request("OPTIONS", "sip:"+domain, "o-1", nil, "", ""); res.status != 200 {
		t.Fatalf("OPTIONS on the registered flow: %d", res.status)
	}
	if res := c.register("alice", 0); res.status != 200 {
		t.Fatalf("Expires 0: %d", res.status)
	}
	if !c.closed(3 * time.Second) {
		t.Fatal("a flow without a registration stayed open")
	}
}

// tryDial opens a TLS flow, or says why not (the edge closes refused connections at once).
func (e *env) tryDial() (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", e.addr, &tls.Config{RootCAs: e.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13})
	if err != nil {
		return nil, err
	}
	// TLS 1.3: the client's handshake ends before the server's; a refused flow shows on the first read
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		var ne net.Error
		if !(errors.As(err, &ne) && ne.Timeout()) {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return conn, nil
}
