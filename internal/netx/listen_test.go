// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package netx

import (
	"context"
	"net"
	"runtime"
	"testing"
)

// clientMSS dials l and returns the client side's MSS: what it may send, which the listener's SYN-ACK bounds.
func clientMSS(t *testing.T, l net.Listener) int {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if s := <-accepted; s != nil {
		defer s.Close()
	}
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mss int
	var gerr error
	if err := rc.Control(func(fd uintptr) { mss, gerr = getMSS(fd) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return mss
}

// The phone's side of a connection may send no segment larger than the MSS the listener announced: on loopback
// (MTU 65536) it would otherwise use tens of kilobytes.
func TestListenAnnouncesTheMSS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("TCP_MAXSEG is set on Linux only")
	}
	l, err := Listen(context.Background(), "127.0.0.1:0", DefaultMSS)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if got := clientMSS(t, l); got > DefaultMSS || got < DefaultMSS-40 {
		t.Fatalf("client MSS %d, want about %d (at most %d)", got, DefaultMSS, DefaultMSS)
	}

	plain, err := Listen(context.Background(), "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if got := clientMSS(t, plain); got <= DefaultMSS {
		t.Fatalf("without an MSS the client MSS is %d: loopback should allow far more than %d", got, DefaultMSS)
	}
}

func TestListenRefusesAnMSSOutOfRange(t *testing.T) {
	for _, mss := range []int{-1, 1, MinMSS - 1, MaxMSS + 1, 9000} {
		if l, err := Listen(context.Background(), "127.0.0.1:0", mss); err == nil {
			l.Close()
			t.Errorf("mss %d accepted", mss)
		}
	}
}

// The option is set on the listening socket itself (Linux copies it to every accepted one).
func TestTheListeningSocketCarriesTheMSS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("TCP_MAXSEG is set on Linux only")
	}
	l, err := Listen(context.Background(), "127.0.0.1:0", 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rc, err := l.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	_ = rc.Control(func(fd uintptr) { got, _ = getMSS(fd) })
	if got != 1000 {
		t.Fatalf("listening socket TCP_MAXSEG %d, want 1000", got)
	}
}
