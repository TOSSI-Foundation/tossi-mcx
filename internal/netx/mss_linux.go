// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package netx

import "syscall"

// setMSS sets TCP_MAXSEG on a socket before listen(): every connection it accepts inherits it, and the SYN-ACK
// announces it to the phone.
func setMSS(fd uintptr, mss int) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss)
}

// getMSS reads a connected socket's current maximum segment size (tests).
func getMSS(fd uintptr) (int, error) {
	return syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG)
}
