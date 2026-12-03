// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// a free range of n ports: asks the system for one free port and hopes the next ones are free too (the tests that
// need exact ports say so if not)
func freeRange(t *testing.T, n int) (int, int) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	p = (p + 3) / 4 * 4 // a block start
	if p+n > 65535 {
		p = 40000
	}
	return p, p + n - 1
}

// client is the member's side: a UDP socket on ip.
func client(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func port(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

func sendTo(t *testing.T, c *net.UDPConn, p int, b string) {
	t.Helper()
	if _, err := c.WriteToUDP([]byte(b), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p}); err != nil {
		t.Fatal(err)
	}
}

func readFrom(t *testing.T, c *net.UDPConn) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("nothing came: %v", err)
	}
	return string(buf[:n])
}

func TestPoolOpensBlocksUntilTheRangeIsFull(t *testing.T) {
	min, max := freeRange(t, 8) // two blocks
	p, err := NewPool(loopback, min, max)
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Open()
	if err != nil {
		t.Skipf("the range %d-%d is not free here: %v", min, max, err)
	}
	b, err := p.Open()
	if err != nil {
		t.Skipf("the range %d-%d is not free here: %v", min, max, err)
	}
	if a.Port(Media)%2 != 0 || a.Port(Control) != a.Port(Media)+1 || a.Port(Floor) != a.Port(Media)+2 {
		t.Fatalf("leg ports %d %d %d", a.Port(Media), a.Port(Control), a.Port(Floor))
	}
	if b.Port(Media) == a.Port(Media) {
		t.Fatal("two legs on one block")
	}
	if _, err := p.Open(); !errors.Is(err, ErrNoPorts) {
		t.Fatalf("a third leg in two blocks: %v", err)
	}
	a.Close()
	a.Close() // twice is harmless
	c, err := p.Open()
	if err != nil {
		t.Fatalf("after a close: %v", err)
	}
	c.Close()
	b.Close()

	if _, err := NewPool(loopback, 40000, 40002); err == nil {
		t.Fatal("a range of 3 ports accepted")
	}
}

func TestLegCarriesPacketsBothWaysAndLatches(t *testing.T) {
	min, max := freeRange(t, 40)
	p, err := NewPool(loopback, min, max)
	if err != nil {
		t.Fatal(err)
	}
	leg, err := p.Open()
	if err != nil {
		t.Skip(err)
	}
	media, floor := client(t, "127.0.0.1"), client(t, "127.0.0.1")
	leg.Expect(loopback, port(media), port(floor))
	got := make(chan Packet, 10)
	done := make(chan struct{})
	go func() {
		leg.Run(func(p Packet) {
			p.Leg.Latch(p.Kind, p.From) // the session latches on packets it authenticated; here, on every one
			got <- p
		})
		close(done)
	}()

	// out: to the ports the SDP gave
	if err := leg.Send(Floor, []byte("granted")); err != nil {
		t.Fatal(err)
	}
	if s := readFrom(t, floor); s != "granted" {
		t.Fatalf("floor client got %q", s)
	}

	// in: each packet says which port it came to (two ports, two readers: in either order)
	sendTo(t, media, leg.Port(Media), "voice")
	sendTo(t, floor, leg.Port(Floor), "request")
	seen := map[Kind]string{}
	for range 2 {
		select {
		case pk := <-got:
			if pk.Leg != leg {
				t.Fatal("a packet without its leg")
			}
			seen[pk.Kind] = string(pk.Data)
		case <-time.After(2 * time.Second):
			t.Fatalf("only %v came", seen)
		}
	}
	if seen[Media] != "voice" || seen[Floor] != "request" {
		t.Fatalf("came as %v", seen)
	}

	// another address is dropped
	stranger := client(t, "127.0.0.2")
	sendTo(t, stranger, leg.Port(Media), "intruder")

	// the member's media now comes from another port of theirs: answers follow it
	moved := client(t, "127.0.0.1")
	sendTo(t, moved, leg.Port(Media), "voice again")
	select {
	case pk := <-got:
		if string(pk.Data) != "voice again" {
			t.Fatalf("got %q: the stranger's packet was taken", pk.Data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the moved member's packet was dropped")
	}
	if err := leg.Send(Media, []byte("to the new port")); err != nil {
		t.Fatal(err)
	}
	if s := readFrom(t, moved); s != "to the new port" {
		t.Fatalf("moved client got %q", s)
	}

	leg.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after Close")
	}
}
