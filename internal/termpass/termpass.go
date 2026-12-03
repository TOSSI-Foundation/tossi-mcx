// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package termpass reads passwords for the command-line tools (mcx-passwd, mcx-users): from a terminal with echo off,
// or one line from a pipe, never from argv (which shows in ps and in the shell history).
package termpass

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

// IsTerminal says whether f is a terminal (then prompts are shown and echo is turned off).
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// EchoOff turns terminal echo off with stty (from a fixed path, not $PATH) and returns how to turn it back on. If
// stty is missing the password is echoed: a warning on errOut says so.
func EchoOff(errOut io.Writer) func() {
	for _, stty := range []string{"/usr/bin/stty", "/bin/stty"} {
		if _, err := os.Stat(stty); err != nil {
			continue
		}
		off := exec.Command(stty, "-echo")
		off.Stdin = os.Stdin
		if off.Run() != nil {
			break
		}
		return func() {
			on := exec.Command(stty, "echo")
			on.Stdin = os.Stdin
			_ = on.Run()
		}
	}
	fmt.Fprintln(errOut, "warning: cannot turn terminal echo off; the password will be visible")
	return func() {}
}

// ReadLine reads one line without its CR LF / LF, refusing more than idms.MaxPasswordLen bytes.
func ReadLine(br *bufio.Reader) (string, error) {
	var b []byte
	defer func() { clear(b) }()
	for {
		c, err := br.ReadByte()
		if errors.Is(err, io.EOF) {
			if len(b) == 0 {
				return "", errors.New("no password on stdin")
			}
			break
		}
		if err != nil {
			return "", err
		}
		if c == '\n' {
			break
		}
		if len(b) > idms.MaxPasswordLen { // one extra byte allowed for a CR
			return "", fmt.Errorf("the password is longer than %d bytes", idms.MaxPasswordLen)
		}
		b = append(b, c)
	}
	if n := len(b); n > 0 && b[n-1] == '\r' {
		b = b[:n-1]
	}
	if len(b) == 0 {
		return "", errors.New("empty password")
	}
	if len(b) > idms.MaxPasswordLen {
		return "", fmt.Errorf("the password is longer than %d bytes", idms.MaxPasswordLen)
	}
	return string(b), nil
}

// ReadNew reads a new password: on a terminal it asks twice and both must match; from a pipe one line. The password
// must pass idms.CheckNewPassword.
func ReadNew(br *bufio.Reader, errOut io.Writer, interactive bool) (string, error) {
	prompt := func(p string) (string, error) {
		if interactive {
			fmt.Fprint(errOut, p)
			defer fmt.Fprintln(errOut)
		}
		return ReadLine(br)
	}
	pw, err := prompt("New password: ")
	if err != nil {
		return "", err
	}
	if why := idms.CheckNewPassword(pw); why != "" {
		return "", errors.New(why)
	}
	if interactive {
		again, err := prompt("Repeat password: ")
		if err != nil || subtle.ConstantTimeCompare([]byte(again), []byte(pw)) != 1 {
			return "", errors.New("the passwords do not match")
		}
	}
	return pw, nil
}
