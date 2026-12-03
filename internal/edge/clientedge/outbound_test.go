// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A client that writes requests and hangs up at once leaves sipgo without the flow to answer on; sipgo then dials the
// request's Via host. The Via is the client's to choose, so that would make the edge connect wherever an
// unauthenticated client says (an internal service, a DNS name). The edge must never send a byte there.
func TestAClosedFlowNeverMakesTheEdgeDialOut(t *testing.T) {
	trap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	var conns, bytes atomic.Int64
	go func() {
		for {
			c, err := trap.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, _ := io.Copy(io.Discard, c)
				bytes.Add(n)
			}()
		}
	}()

	e := start(t, nil)
	for round := 0; round < 10; round++ {
		conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, "OPTIONS sip:%s SIP/2.0\r\nVia: SIP/2.0/TLS %s;branch=z9hG4bK-trap-%d-%d\r\nMax-Forwards: 70\r\n"+
				"From: <%s>;tag=%d\r\nTo: <%s>\r\nCall-ID: trap-%d-%d\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
				domain, trap.Addr(), round, i, alice, i, alice, round, i)
		}
		_, _ = conn.Write([]byte(b.String()))
		_ = conn.Close()
	}
	// a ClientHello would arrive within milliseconds; the trap's readers give up after 2 s
	time.Sleep(2500 * time.Millisecond)
	if n, c := bytes.Load(), conns.Load(); n != 0 || c != 0 {
		t.Fatalf("the edge connected %d times to a client-chosen Via address and sent %d bytes", c, n)
	}
}
