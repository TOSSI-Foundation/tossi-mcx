// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/relay"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/session"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
)

// TestWithTheRealCallManager runs a REGISTER, a chat group call join and a BYE through the real session.Manager: the
// session layer's sign-in check sees the edge's registration, and the SDP answer comes back over TLS.
func TestWithTheRealCallManager(t *testing.T) {
	dir := t.TempDir()
	if err := tlscert.Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := tlscert.ServerTLSConfig(filepath.Join(dir, tlscert.ServerCertFile), filepath.Join(dir, tlscert.ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pemCA, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemCA)

	users := directory.NewStore()
	groups, err := directory.NewGroups([]directory.Group{{ID: fireTeam, Members: []string{alice, bob}}})
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	pool, err := relay.NewPool(loopback, 41000, 41099)
	if err != nil {
		t.Fatal(err)
	}
	calls := session.NewManager(session.Config{Address: loopback, Floor: arbiter.DefaultConfig()}, groups, users, pool)
	t.Cleanup(calls.Close)
	v := &fakeVerifier{tokens: map[string]Claims{}}
	v.add("alice", alice, time.Hour)
	srv, err := New(Config{TLS: tlsCfg, Domain: domain, PSI: "mcptt", AllowClearMedia: true}, v, users, calls, groups)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, l) }()
	t.Cleanup(func() { cancel(); <-done })

	e := &env{addr: l.Addr().String(), roots: roots}
	c := e.dial(t)
	if res := c.register("alice", 600); res.status != 200 {
		t.Fatalf("REGISTER: %d", res.status)
	}
	res := c.invite("alice", "call-1")
	if res.status != 200 || !strings.Contains(res.body, "m=application ") || !strings.Contains(res.body, "c=IN IP4 127.0.0.1") {
		t.Fatalf("INVITE: %d\n%s", res.status, res.body)
	}
	if n, m := calls.Stats(); n != 1 || m != 1 {
		t.Fatalf("calls %d members %d, want 1 and 1", n, m)
	}
	if res := c.bye("call-1"); res.status != 200 {
		t.Fatalf("BYE: %d", res.status)
	}
	if n, m := calls.Stats(); n != 0 || m != 0 {
		t.Fatalf("after BYE: calls %d members %d", n, m)
	}
}
