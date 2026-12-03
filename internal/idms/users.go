// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
)

// userSet is one version of the accounts. It is never changed in place: a reload or a password change builds a new
// one and swaps it in whole, so a login always sees one consistent set.
type userSet struct {
	byName    map[string]User
	byID      map[string]bool // the accounts' MC identities, canonical (directory.Identity)
	dummyHash string          // checked for unknown usernames, at the cost of the strongest hash in the set
}

func newUserSet(users []User) (*userSet, error) {
	if err := checkUsers(users); err != nil {
		return nil, err
	}
	s := &userSet{byName: make(map[string]User, len(users)), byID: make(map[string]bool, len(users))}
	maxIter := 0
	for _, u := range users {
		s.byName[u.Username] = u
		if id, err := directory.ParseIdentity(u.MCPTTID); err == nil {
			s.byID[id] = true
		}
		iter, _, _, _ := parseHash(u.PasswordHash) // checked by checkUsers
		maxIter = max(maxIter, iter)
	}
	if maxIter == 0 {
		maxIter = DefaultIterations
	}
	var err error
	if s.dummyHash, err = dummyHash(maxIter); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *userSet) list() []User {
	out := make([]User, 0, len(s.byName))
	for _, u := range s.byName {
		out = append(out, u)
	}
	return out
}

// usersCheckEvery bounds how often a login looks at the users file: a changed file is picked up within this time.
const usersCheckEvery = 2 * time.Second

// fileStamp tells whether a file changed: an edit, or a rename over it (mcx-users), changes one of them.
type fileStamp struct {
	mod  time.Time
	size int64
	ino  uint64
}

func stampOf(path string) (fileStamp, error) {
	st, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{mod: st.ModTime(), size: st.Size(), ino: inode(st)}, nil
}

// currentUsers is the account set for a login: the users file is read again when it changed (checked at most every
// usersCheckEvery). A file that no longer loads is refused and the set before it stays: a typo must not lock
// everybody out.
func (i *IdMS) currentUsers() *userSet {
	if i.usersFile == "" {
		return i.users.Load()
	}
	now := i.now()
	i.usersMu.Lock()
	defer i.usersMu.Unlock()
	if now.Sub(i.usersChecked) < usersCheckEvery {
		return i.users.Load()
	}
	i.usersChecked = now
	st, err := stampOf(i.usersFile)
	if err != nil {
		if !i.usersBroken {
			i.logf("idms: users file unreadable, keeping the %d users loaded before: %v", len(i.users.Load().byName), err)
			i.usersBroken = true
		}
		return i.users.Load()
	}
	if st == i.usersStamp {
		return i.users.Load()
	}
	users, err := LoadUsersFile(i.usersFile)
	var set *userSet
	if err == nil {
		set, err = newUserSet(users)
	}
	if err != nil {
		i.usersStamp = st // logged once per version of the file
		i.logf("idms: users file refused, keeping the %d users loaded before: %v", len(i.users.Load().byName), err)
		return i.users.Load()
	}
	old := i.users.Load()
	i.users.Store(set)
	i.usersStamp, i.usersBroken = st, false
	i.logf("idms: users file reloaded: %d users", len(set.byName))
	// an account whose password was reset or that was removed (mcx-users) keeps no sign-in made before
	for name, was := range old.byName {
		if now, ok := set.byName[name]; !ok || now.PasswordHash != was.PasswordHash {
			if n := i.refresh.revokeUser(name); n > 0 {
				i.logf("idms: account changed in the users file: %d sign-ins ended user=%s", n, mask(name))
			}
		}
	}
	return set
}

// changePassword sets one user's password hash, in the users file when there is one (re-read first, so an edit made
// meanwhile is kept), then in memory.
func (i *IdMS) changePassword(username, hash string) error {
	i.usersMu.Lock()
	defer i.usersMu.Unlock()
	users := i.users.Load().list()
	if i.usersFile != "" {
		var err error
		if users, err = LoadUsersFile(i.usersFile); err != nil {
			return err
		}
	}
	found := false
	for n := range users {
		if users[n].Username == username {
			users[n].PasswordHash, found = hash, true
		}
	}
	if !found {
		return errors.New("idms: no such user")
	}
	set, err := newUserSet(users)
	if err != nil {
		return err
	}
	if i.usersFile != "" {
		if err := SaveUsersFile(i.usersFile, users); err != nil {
			return err
		}
		if st, err := stampOf(i.usersFile); err == nil {
			i.usersStamp = st // our own write: no reload needed
		}
	}
	i.users.Store(set)
	return nil
}

// SaveUsersFile writes the users file atomically: a new file (mode 0600) in the same directory, synced, then renamed
// over the old one, so a reader sees the old file or the new one, never half of one.
func SaveUsersFile(path string, users []User) error {
	if err := checkUsers(users); err != nil {
		return err
	}
	type entry struct {
		Username     string `yaml:"username"`
		MCPTTID      string `yaml:"mcpttId"`
		PasswordHash string `yaml:"passwordHash"`
	}
	doc := struct {
		Users []entry `yaml:"users"`
	}{}
	for _, u := range users {
		doc.Users = append(doc.Users, entry{u.Username, u.MCPTTID, u.PasswordHash})
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("idms: users file: %w", err)
	}
	return writePrivateFile(path, append([]byte("# TossiCore MCX IdMS users: edit with mcx-users, keep mode 0600\n"), b...))
}

// writePrivateFile replaces path with data, mode 0600, atomically (temp file in the same directory + rename).
func writePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("idms: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("idms: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("idms: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("idms: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("idms: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("idms: %w", err)
	}
	ok = true
	return nil
}
