// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

func mcxUsers(t *testing.T, file, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(append([]string{"-file", file}, args...), strings.NewReader(stdin), &out, &errOut, false)
	return code, out.String(), errOut.String()
}

const (
	id88 = "sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org"
	id89 = "sip:001010100007489@ims.mnc001.mcc001.3gppnetwork.org"
)

// The operator's whole round: add two accounts with chosen passwords, change one, remove one; the file stays 0600
// and holds no password.
func TestAddPasswdListRemove(t *testing.T) {
	file := filepath.Join(t.TempDir(), "users.yaml")
	if code, _, e := mcxUsers(t, file, "fire-chief-88\n", "add", "chief", id88); code != 0 {
		t.Fatalf("add chief: %d %s", code, e)
	}
	if code, _, e := mcxUsers(t, file, "rescue-team-89\n", "add", "rescuer", id89); code != 0 {
		t.Fatalf("add rescuer: %d %s", code, e)
	}
	users, err := idms.LoadUsersFile(file)
	if err != nil || len(users) != 2 || !idms.CheckPassword(users[0].PasswordHash, "fire-chief-88") {
		t.Fatalf("after add: %v %v", users, err)
	}
	if code, _, e := mcxUsers(t, file, "a-new-secret\n", "passwd", "chief"); code != 0 {
		t.Fatalf("passwd: %d %s", code, e)
	}
	users, _ = idms.LoadUsersFile(file)
	if idms.CheckPassword(users[0].PasswordHash, "fire-chief-88") || !idms.CheckPassword(users[0].PasswordHash, "a-new-secret") {
		t.Fatal("passwd did not change the password")
	}
	code, out, _ := mcxUsers(t, file, "", "list")
	if code != 0 || !strings.Contains(out, "chief") || !strings.Contains(out, id89) || strings.Contains(out, "pbkdf2") {
		t.Fatalf("list: %d %q", code, out)
	}
	if code, _, e := mcxUsers(t, file, "", "remove", "rescuer"); code != 0 {
		t.Fatalf("remove: %d %s", code, e)
	}
	if code, _, _ := mcxUsers(t, file, "", "remove", "chief"); code == 0 {
		t.Fatal("the last account was removed")
	}
	st, _ := os.Stat(file)
	b, _ := os.ReadFile(file)
	if st.Mode().Perm() != 0o600 || strings.Contains(string(b), "a-new-secret") {
		t.Fatalf("file mode %04o or holds the password", st.Mode().Perm())
	}
}

func TestAddRefusesBadInput(t *testing.T) {
	file := filepath.Join(t.TempDir(), "users.yaml")
	mcxUsers(t, file, "good-password\n", "add", "chief", id88)
	for _, tc := range []struct {
		stdin string
		args  []string
		want  string
	}{
		{"good-password\n", []string{"add", "chief", id89}, "exists already"},
		{"good-password\n", []string{"add", "other", id88}, "MCPTT ID already"},
		{"short\n", []string{"add", "other", id89}, "at least 8"},
		{"good-password\n", []string{"add", "bad name", id89}, "username"},
		{"good-password\n", []string{"add", "other", "tel:+911234"}, "SIP URI"},
		{"", []string{"passwd", "nobody"}, "no account"},
		{"", []string{"frobnicate"}, "usage"},
	} {
		code, _, e := mcxUsers(t, file, tc.stdin, tc.args...)
		if code == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%v: code %d, stderr %q; want it to mention %q", tc.args, code, e, tc.want)
		}
	}
}
