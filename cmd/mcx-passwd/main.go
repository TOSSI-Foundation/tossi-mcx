// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Command mcx-passwd makes the passwordHash of an IdMS users-file entry (pbkdf2-sha256$<iterations>$<salt>$<key>).
// It reads the password from stdin, one line, and prints only the hash, so the password never appears in argv, shell
// history or the output:
//
//	mcx-passwd < password.txt     # from a file or a pipe
//	mcx-passwd                    # on a terminal: asks twice, echo off
package main

import (
	"bufio"
	"crypto/subtle"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"unicode/utf8"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/termpass"
)

const minPasswordRunes = 8

func main() {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: mcx-passwd < password-file   (or run on a terminal to type it)")
		fmt.Fprintln(os.Stderr, "prints the pbkdf2-sha256 hash for the IdMS users file; nothing else")
	}
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	interactive := termpass.IsTerminal(os.Stdin)
	restore := func() {}
	if interactive {
		restore = termpass.EchoOff(os.Stderr)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sig
			restore()
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		}()
	}
	code := run(os.Stdin, os.Stdout, os.Stderr, interactive)
	restore()
	os.Exit(code)
}

// run reads the password (twice when interactive), checks it and prints its hash. Prompts and errors go to errOut;
// out gets the hash only.
func run(in io.Reader, out, errOut io.Writer, interactive bool) int {
	br := bufio.NewReader(in)
	prompt := func(p string) (string, error) {
		if interactive {
			fmt.Fprint(errOut, p)
			defer fmt.Fprintln(errOut)
		}
		return termpass.ReadLine(br)
	}
	pw, err := prompt("Password: ")
	if err != nil {
		fmt.Fprintf(errOut, "mcx-passwd: %v\n", err)
		return 1
	}
	if !utf8.ValidString(pw) || utf8.RuneCountInString(pw) < minPasswordRunes {
		fmt.Fprintf(errOut, "mcx-passwd: the password must be valid UTF-8 and at least %d characters\n", minPasswordRunes)
		return 1
	}
	if interactive {
		again, err := prompt("Repeat password: ")
		if err != nil || subtle.ConstantTimeCompare([]byte(again), []byte(pw)) != 1 {
			fmt.Fprintln(errOut, "mcx-passwd: the passwords do not match")
			return 1
		}
	}
	h, err := idms.HashPassword(pw)
	if err != nil {
		fmt.Fprintf(errOut, "mcx-passwd: %v\n", err)
		return 1
	}
	fmt.Fprintln(out, h)
	return 0
}
