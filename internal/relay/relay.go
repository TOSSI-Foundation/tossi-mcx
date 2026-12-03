// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package relay carries a call's packets: each member gets a leg — their own UDP ports for media (RTP), its RTCP and
// floor control — so who sent a packet is known from the port it came to, not from where it says it came from.
package relay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

// Kind is which of a leg's ports a packet came to.
type Kind int

const (
	Media   Kind = iota // RTP: the voice (or video) itself
	Control             // RTCP of the media: reports, not used yet
	Floor               // floor control: RTCP APP "MCPT" messages (TS 24.380)
)

func (k Kind) String() string {
	return [...]string{"media", "control", "floor"}[k]
}

// Packet is one datagram that came to a leg.
type Packet struct {
	Leg  *Leg
	Kind Kind
	From netip.AddrPort // where it came from: Latch moves the leg there once the packet is known to be the member's
	Data []byte         // the packet's own copy: the reader's buffer is not shared
}

// maxDatagram is the largest packet read: an RTP packet of a video frame slice stays well under the 1500-octet MTU.
const maxDatagram = 2048

// Pool opens legs on blocks of ports inside a range: block k is ports min+4k (RTP), +1 (its RTCP), +2 (floor
// control); +3 is left free so a block starts on an even port, as RTP wants (RFC 3550 §11).
type Pool struct {
	bind   netip.Addr
	min    int
	blocks int

	mu   sync.Mutex
	next int // the block to try first: legs go round the range, so a port just closed is not reused at once
}

// NewPool makes a pool on bind (the address to listen on) for the ports min..max.
func NewPool(bind netip.Addr, min, max int) (*Pool, error) {
	if min%2 != 0 {
		min++
	}
	if min < 1024 || max > 65535 || max-min+1 < 4 {
		return nil, fmt.Errorf("media ports %d-%d: need at least 4 ports between 1024 and 65535", min, max)
	}
	return &Pool{bind: bind, min: min, blocks: (max - min + 1) / 4}, nil
}

// ErrNoPorts is returned when every block is in use.
var ErrNoPorts = errors.New("no free media ports")

// Open opens a leg on the next free block. A block is free when all three of its ports can be bound: the system, not
// a list kept here, says what is in use, so a port taken by another program is skipped too.
func (p *Pool) Open() (*Leg, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < p.blocks; i++ {
		k := (p.next + i) % p.blocks
		if l, err := p.openBlock(p.min + 4*k); err == nil {
			p.next = (k + 1) % p.blocks
			return l, nil
		}
	}
	return nil, ErrNoPorts
}

func (p *Pool) openBlock(base int) (*Leg, error) {
	l := &Leg{}
	for i := range l.conns {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.bind, uint16(base+i))))
		if err != nil {
			l.closeConns()
			return nil, err
		}
		l.conns[i] = c
	}
	return l, nil
}

// Leg is one member's ports in a call, and where their packets go back to.
type Leg struct {
	conns [3]*net.UDPConn // by Kind
	peer  [3]atomic.Pointer[netip.AddrPort]
	ip    netip.Addr // the member's address from their SDP: only packets from it are taken
	once  sync.Once
}

// Port is the local port of kind k, to put in the SDP answer.
func (l *Leg) Port(k Kind) int { return l.conns[k].LocalAddr().(*net.UDPAddr).Port }

// Expect says where the member's SDP says they send from and receive at: ip, and the ports for media and floor
// control. Packets from any other address are dropped; Latch moves a kind's peer to the port the member's packets
// really come from. Call it before Run.
func (l *Leg) Expect(ip netip.Addr, mediaPort, floorPort int) {
	l.ip = ip.Unmap()
	l.setPeer(Media, netip.AddrPortFrom(l.ip, uint16(mediaPort)))
	l.setPeer(Control, netip.AddrPortFrom(l.ip, uint16(mediaPort+1)))
	l.setPeer(Floor, netip.AddrPortFrom(l.ip, uint16(floorPort)))
}

func (l *Leg) setPeer(k Kind, a netip.AddrPort) { l.peer[k].Store(&a) }

// Latch sends kind k's packets to from from now on ("latching", as symmetric RTP does for clients behind NAT, RFC
// 4961). The caller latches only on a packet it knows is the member's (one that passed SRTP or SRTCP): a packet
// from the member's address alone could come from anyone behind the same NAT, and would take their media away.
func (l *Leg) Latch(k Kind, from netip.AddrPort) {
	if from.Addr().Unmap() != l.ip {
		return
	}
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if p := l.peer[k].Load(); p == nil || *p != from {
		l.setPeer(k, from)
	}
}

// Run reads the leg's three ports and gives every packet from the member to deliver, until Close. deliver is called
// from three goroutines at once (one per port).
func (l *Leg) Run(deliver func(Packet)) {
	var wg sync.WaitGroup
	for k := range l.conns {
		wg.Add(1)
		go func(k Kind) {
			defer wg.Done()
			l.read(k, deliver)
		}(Kind(k))
	}
	wg.Wait()
}

func (l *Leg) read(k Kind, deliver func(Packet)) {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := l.conns[k].ReadFromUDPAddrPort(buf)
		if err != nil {
			return // closed
		}
		if from.Addr().Unmap() != l.ip {
			continue // not the member
		}
		deliver(Packet{Leg: l, Kind: k, From: from, Data: append([]byte(nil), buf[:n]...)})
	}
}

// Send sends b to the member's port of kind k. It is safe from any goroutine.
func (l *Leg) Send(k Kind, b []byte) error {
	p := l.peer[k].Load()
	if p == nil {
		return fmt.Errorf("%v: no address for the member yet", k)
	}
	_, err := l.conns[k].WriteToUDPAddrPort(b, *p)
	return err
}

// Close closes the ports; Run returns once its readers have stopped. Closing twice does nothing.
func (l *Leg) Close() { l.once.Do(l.closeConns) }

func (l *Leg) closeConns() {
	for _, c := range l.conns {
		if c != nil {
			c.Close()
		}
	}
}
