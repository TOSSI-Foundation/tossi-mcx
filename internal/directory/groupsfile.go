// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// The groups file (configuration.groupsFile) is the live list of groups: mcx-groups edits it, the server reads it
// again when it changes, so a group is created or a member added without a restart.
//
//	groups:
//	  - id: sip:fire-team@ims.mnc001.mcc001.3gppnetwork.org
//	    name: Fire team
//	    members: [sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org, ...]

type groupsDoc struct {
	Groups []struct {
		ID      string   `yaml:"id"`
		Name    string   `yaml:"name"`
		Members []string `yaml:"members"`
	} `yaml:"groups"`
}

// LoadGroupsFile reads and checks the groups file (as NewGroups checks a list).
func LoadGroupsFile(path string) ([]Group, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return nil, err
	}
	var doc groupsDoc
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("groups file %s: %w", path, err)
	}
	out := make([]Group, 0, len(doc.Groups))
	for _, g := range doc.Groups {
		out = append(out, Group{ID: g.ID, Name: g.Name, Members: g.Members})
	}
	if _, err := buildIndex(out); err != nil {
		return nil, fmt.Errorf("groups file %s: %w", path, err)
	}
	return out, nil
}

// SaveGroupsFile writes the groups file atomically (a new file in the same directory, synced, renamed over the old),
// mode 0600: group membership is not public.
func SaveGroupsFile(path string, groups []Group) error {
	if _, err := buildIndex(groups); err != nil {
		return err
	}
	var doc groupsDoc
	for _, g := range groups {
		doc.Groups = append(doc.Groups, struct {
			ID      string   `yaml:"id"`
			Name    string   `yaml:"name"`
			Members []string `yaml:"members"`
		}{g.ID, g.Name, g.Members})
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	b = append([]byte("# TossiCore MCX groups: edit with mcx-groups; the server reloads it within seconds\n"), b...)
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // gone after the rename; removes a half-written file otherwise
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
