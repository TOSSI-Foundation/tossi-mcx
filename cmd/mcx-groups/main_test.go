// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
)

func groups(t *testing.T, file string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(append([]string{"-file", file}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

const (
	rescue = "sip:rescue@ims.example"
	u88    = "sip:001010100007488@ims.example"
	u89    = "sip:001010100007489@ims.example"
)

func TestGroupLifecycle(t *testing.T) {
	file := filepath.Join(t.TempDir(), "groups.yaml")
	if c, _, e := groups(t, file, "create", rescue, "Rescue team", u88); c != 0 {
		t.Fatalf("create: %s", e)
	}
	if c, _, e := groups(t, file, "add", rescue, u89, u88); c != 0 { // u88 again: no change
		t.Fatalf("add: %s", e)
	}
	got, err := directory.LoadGroupsFile(file)
	if err != nil || len(got) != 1 || len(got[0].Members) != 2 {
		t.Fatalf("after add: %v %v", got, err)
	}
	if c, _, e := groups(t, file, "rename", rescue, "Rescue"); c != 0 {
		t.Fatalf("rename: %s", e)
	}
	if c, _, _ := groups(t, file, "remove", rescue, u88, u89); c == 0 {
		t.Fatal("the last members were removed")
	}
	if c, _, e := groups(t, file, "remove", rescue, u88); c != 0 {
		t.Fatalf("remove: %s", e)
	}
	_, out, _ := groups(t, file, "list")
	if !strings.Contains(out, `"Rescue"`) || !strings.Contains(out, u89) || strings.Contains(out, u88) {
		t.Fatalf("list: %q", out)
	}
	if c, _, e := groups(t, file, "delete", rescue); c != 0 {
		t.Fatalf("delete: %s", e)
	}
	if c, _, _ := groups(t, file, "create", rescue, "x", "not-a-uri"); c == 0 {
		t.Fatal("a bad member was accepted")
	}
	if c, _, e := groups(t, file, "add", "sip:nope@ims.example", u88); c == 0 || !strings.Contains(e, "no group") {
		t.Fatalf("add to a missing group: %d %s", c, e)
	}
}
