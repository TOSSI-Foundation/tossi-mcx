// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Command mcx-groups manages TossiCore MCX's groups live: the running server reads the groups file again within
// seconds, so a group is created or a member added without a restart, and the apps get the new list.
//
//	mcx-groups list
//	mcx-groups create sip:rescue@ims.mnc001.mcc001.3gppnetwork.org "Rescue team" sip:001010100007488@... [more members]
//	mcx-groups add sip:rescue@... sip:001010100007489@...
//	mcx-groups remove sip:rescue@... sip:001010100007489@...
//	mcx-groups rename sip:rescue@... "Rescue team 2"
//	mcx-groups delete sip:rescue@...
//
// The file is the configuration's groupsFile (-cfg, default config/mcxcfg.yaml), or -file.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/TOSSI-Foundation/tossi-mcx/factory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage: mcx-groups [-cfg config/mcxcfg.yaml | -file groups.yaml] <command>
  list                                  the groups and their members
  create <group> <name> <member>...     a new group (at least one member)
  add <group> <member>...               members into a group
  remove <group> <member>...            members out of a group (the last one stays)
  rename <group> <name>                 a group's name
  delete <group>                        a group`

func run(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("mcx-groups", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("cfg", "config/mcxcfg.yaml", "the TossiCore MCX configuration (its groupsFile)")
	file := fs.String("file", "", "the groups file itself (instead of -cfg)")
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
			fmt.Fprintf(errOut, "mcx-groups: %v\n", err)
			return 1
		}
		if path = c.Configuration.GroupsFile; path == "" {
			fmt.Fprintf(errOut, "mcx-groups: %s has no groupsFile: the groups are fixed in the configuration\n", *cfgPath)
			return 1
		}
	}
	groups, err := directory.LoadGroupsFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(errOut, "mcx-groups: %v\n", err)
		return 1
	}
	cmd, rest := fs.Arg(0), fs.Args()[1:]
	switch {
	case cmd == "list" && len(rest) == 0:
		for _, g := range groups {
			fmt.Fprintf(out, "%s  %q  %d members\n", g.ID, g.Name, len(g.Members))
			for _, m := range g.Members {
				fmt.Fprintf(out, "    %s\n", m)
			}
		}
		fmt.Fprintf(out, "%d groups in %s\n", len(groups), path)
		return 0
	case cmd == "create" && len(rest) >= 3:
		groups, err = create(groups, rest[0], rest[1], rest[2:])
	case cmd == "add" && len(rest) >= 2:
		groups, err = change(groups, rest[0], func(g *directory.Group) error { return addMembers(g, rest[1:]) })
	case cmd == "remove" && len(rest) >= 2:
		groups, err = change(groups, rest[0], func(g *directory.Group) error { return removeMembers(g, rest[1:]) })
	case cmd == "rename" && len(rest) == 2:
		groups, err = change(groups, rest[0], func(g *directory.Group) error { g.Name = rest[1]; return nil })
	case cmd == "delete" && len(rest) == 1:
		groups, err = remove(groups, rest[0])
	default:
		fs.Usage()
		return 2
	}
	if err == nil {
		err = directory.SaveGroupsFile(path, groups)
	}
	if err != nil {
		fmt.Fprintf(errOut, "mcx-groups: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "%s %s: done; the running server picks it up within a few seconds\n", cmd, rest[0])
	return 0
}

func find(groups []directory.Group, id string) int {
	cid, err := directory.ParseIdentity(id)
	if err != nil {
		return -1
	}
	for i, g := range groups {
		if g.ID == cid {
			return i
		}
	}
	return -1
}

func create(groups []directory.Group, id, name string, members []string) ([]directory.Group, error) {
	if find(groups, id) >= 0 {
		return nil, fmt.Errorf("%s exists already", id)
	}
	g := directory.Group{ID: id, Name: strings.TrimSpace(name)}
	if err := addMembers(&g, members); err != nil {
		return nil, err
	}
	return append(groups, g), nil
}

func change(groups []directory.Group, id string, f func(*directory.Group) error) ([]directory.Group, error) {
	i := find(groups, id)
	if i < 0 {
		return nil, fmt.Errorf("no group %s", id)
	}
	if err := f(&groups[i]); err != nil {
		return nil, err
	}
	return groups, nil
}

func remove(groups []directory.Group, id string) ([]directory.Group, error) {
	i := find(groups, id)
	if i < 0 {
		return nil, fmt.Errorf("no group %s", id)
	}
	return append(groups[:i:i], groups[i+1:]...), nil
}

func addMembers(g *directory.Group, members []string) error {
	have := map[string]bool{}
	for _, m := range g.Members {
		if c, err := directory.ParseIdentity(m); err == nil {
			have[c] = true
		}
	}
	for _, m := range members {
		c, err := directory.ParseIdentity(m)
		if err != nil {
			return fmt.Errorf("member %q: %w", m, err)
		}
		if have[c] {
			continue // already in: adding again changes nothing
		}
		have[c] = true
		g.Members = append(g.Members, c)
	}
	return nil
}

func removeMembers(g *directory.Group, members []string) error {
	drop := map[string]bool{}
	for _, m := range members {
		c, err := directory.ParseIdentity(m)
		if err != nil {
			return fmt.Errorf("member %q: %w", m, err)
		}
		drop[c] = true
	}
	var keep []string
	for _, m := range g.Members {
		if c, _ := directory.ParseIdentity(m); !drop[c] {
			keep = append(keep, m)
		}
	}
	if len(keep) == 0 {
		return errors.New("a group keeps at least one member (delete removes the group)")
	}
	g.Members = keep
	return nil
}
