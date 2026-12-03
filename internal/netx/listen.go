// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package netx opens the TCP listeners the MCX app connects to.
//
// A phone's packets cross the RAN and the N3 GTP-U tunnel, which adds about 44 bytes (outer IP, UDP, GTP-U and its
// PDU session container) to every packet. A phone that fills its segments to its own MTU then sends packets the
// tunnel cannot carry, and they are dropped without a word: small messages (REGISTER) get through, the first large
// one (a multipart INVITE) never does (seen live 2026-11-11: the phone offered MSS 1408, nothing larger than 1242
// bytes ever arrived, and every INVITE ended in 408). Announcing a smaller MSS in the SYN-ACK keeps every segment
// the phone sends small enough for any such path, whatever MTU the phone believes it has.
package netx

import (
	"context"
	"fmt"
	"net"
	"syscall"
)

// DefaultMSS is the TCP maximum segment size announced to phones: 1200 bytes of payload, so a full segment is
// 1252 bytes of IP (with TCP timestamps) and about 1300 inside the GTP-U tunnel, well under a 1500-byte link.
const DefaultMSS = 1200

// MinMSS and MaxMSS bound a configured MSS: 536 is the IPv4 minimum every host must accept (RFC 9293), 1460 the
// most a 1500-byte link carries.
const (
	MinMSS = 536
	MaxMSS = 1460
)

// Listen opens a TCP listener on addr whose connections announce mss as their maximum segment size. mss 0 leaves
// the system's choice (the link MTU).
func Listen(ctx context.Context, addr string, mss int) (net.Listener, error) {
	if mss != 0 && (mss < MinMSS || mss > MaxMSS) {
		return nil, fmt.Errorf("tcp mss %d: %d to %d, or 0 for the system default", mss, MinMSS, MaxMSS)
	}
	lc := net.ListenConfig{}
	if mss != 0 {
		lc.Control = func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) { serr = setMSS(fd, mss) }); err != nil {
				return err
			}
			if serr != nil {
				return fmt.Errorf("set TCP_MAXSEG %d: %w", mss, serr)
			}
			return nil
		}
	}
	return lc.Listen(ctx, "tcp", addr)
}
