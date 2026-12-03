// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Command mcx-users manages the TossiCore MCX IdMS accounts. The operator chooses each password (typed twice with the
// echo off, or one line from a pipe; never on the command line), and the running server picks the change up within
// seconds: no restart. A changed or removed account's other sign-ins end.
//
//	mcx-users list
//	mcx-users add alice sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org
//	mcx-users passwd alice
//	mcx-users remove alice
//
// The users file is the one in the MCX configuration (-cfg, default config/mcxcfg.yaml), or -file.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/TOSSI-Foundation/tossi-mcx/factory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/termpass"
)

func main() {
	interactive := termpass.IsTerminal(os.Stdin)
	restore := func() {}
	if interactive && len(os.Args) > 1 && needsPassword(os.Args[1:]) {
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
	code := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, interactive)
	restore()
	os.Exit(code)
}

func needsPassword(args []string) bool {
	for _, a := range args {
		if a == "add" || a == "passwd" {
			return true
		}
	}
	return false
}

const usage = `usage: mcx-users [-cfg config/mcxcfg.yaml | -file users.yaml] <command>
  list                     the accounts
  add <username> <mcpttId> a new account (asks for its password)
  passwd <username>        a new password for an account
  remove <username>        delete an account`

func run(args []string, in io.Reader, out, errOut io.Writer, interactive bool) int {
	fs := flag.NewFlagSet("mcx-users", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("cfg", "config/mcxcfg.yaml", "the TossiCore MCX configuration (its idms.usersFile)")
	file := fs.String("file", "", "the users file itself (instead of -cfg)")
	fs.Usage = func() { fmt.Fprintln(errOut, usage) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	path := *file
	if path == "" {
		c, err := factory.Load(*cfgPath)
		if err != nil {
			fmt.Fprintf(errOut, "mcx-users: %v\n", err)
			return 1
		}
		if c.Configuration.IdMS == nil {
			fmt.Fprintf(errOut, "mcx-users: %s has no idms section\n", *cfgPath)
			return 1
		}
		path = c.Configuration.IdMS.UsersFile
	}
	users, err := load(path)
	if err != nil {
		fmt.Fprintf(errOut, "mcx-users: %v\n", err)
		return 1
	}
	br := bufio.NewReader(in)
	cmd, rest := fs.Arg(0), fs.Args()[1:]
	switch {
	case cmd == "list" && len(rest) == 0:
		sort.Slice(users, func(a, b int) bool { return users[a].Username < users[b].Username })
		for _, u := range users {
			fmt.Fprintf(out, "%-20s %s\n", u.Username, u.MCPTTID)
		}
		fmt.Fprintf(out, "%d accounts in %s\n", len(users), path)
		return 0
	case cmd == "add" && len(rest) == 2:
		users, err = add(users, rest[0], rest[1], br, errOut, interactive)
	case cmd == "passwd" && len(rest) == 1:
		users, err = passwd(users, rest[0], br, errOut, interactive)
	case cmd == "remove" && len(rest) == 1:
		users, err = remove(users, rest[0])
	default:
		fs.Usage()
		return 2
	}
	if err == nil {
		err = idms.SaveUsersFile(path, users)
	}
	if err != nil {
		fmt.Fprintf(errOut, "mcx-users: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "%s %s: done; the running server picks it up within a few seconds\n", cmd, rest[0])
	return 0
}

// load reads the users file; a missing file is an empty list (the first add creates it).
func load(path string) ([]idms.User, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return idms.LoadUsersFile(path)
}

func validUsername(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-@", c)) {
			return false
		}
	}
	return true
}

func add(users []idms.User, name, mcpttID string, br *bufio.Reader, errOut io.Writer, interactive bool) ([]idms.User, error) {
	if !validUsername(name) {
		return nil, errors.New("username: 1-64 of a-z A-Z 0-9 . _ - @")
	}
	if !strings.HasPrefix(mcpttID, "sip:") || !strings.Contains(mcpttID, "@") || strings.ContainsAny(mcpttID, " <>\"") {
		return nil, errors.New("mcpttId: a SIP URI, sip:<user>@<domain>")
	}
	for _, u := range users {
		if u.Username == name {
			return nil, fmt.Errorf("%s exists already (passwd changes its password)", name)
		}
		if strings.EqualFold(u.MCPTTID, mcpttID) {
			return nil, fmt.Errorf("%s is %s's MCPTT ID already", mcpttID, u.Username)
		}
	}
	hash, err := newHash(br, errOut, interactive)
	if err != nil {
		return nil, err
	}
	return append(users, idms.User{Username: name, MCPTTID: mcpttID, PasswordHash: hash}), nil
}

func passwd(users []idms.User, name string, br *bufio.Reader, errOut io.Writer, interactive bool) ([]idms.User, error) {
	for n := range users {
		if users[n].Username == name {
			hash, err := newHash(br, errOut, interactive)
			if err != nil {
				return nil, err
			}
			users[n].PasswordHash = hash
			return users, nil
		}
	}
	return nil, fmt.Errorf("no account %s", name)
}

func remove(users []idms.User, name string) ([]idms.User, error) {
	for n, u := range users {
		if u.Username == name {
			if len(users) == 1 {
				return nil, errors.New("the last account cannot be removed (the server needs one)")
			}
			return append(users[:n:n], users[n+1:]...), nil
		}
	}
	return nil, fmt.Errorf("no account %s", name)
}

func newHash(br *bufio.Reader, errOut io.Writer, interactive bool) (string, error) {
	pw, err := termpass.ReadNew(br, errOut, interactive)
	if err != nil {
		return "", err
	}
	return idms.HashPassword(pw)
}
