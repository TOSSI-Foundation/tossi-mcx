// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package netx

import "errors"

// TossiCore MCX runs on Linux; elsewhere (a developer's laptop) the MSS is left to the system.
func setMSS(uintptr, int) error { return nil }

func getMSS(uintptr) (int, error) { return 0, errors.New("TCP_MAXSEG is read on Linux only") }
