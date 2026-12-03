// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

func TestRun(t *testing.T) {
	const pw = "correct horse battery"
	cases := []struct {
		name        string
		in          string
		interactive bool
		ok          bool
	}{
		{"pipe", pw + "\n", false, true},
		{"pipe CRLF, no second line needed", pw + "\r\nignored\n", false, true},
		{"terminal, typed twice", pw + "\n" + pw + "\n", true, true},
		{"terminal, mismatch", pw + "\n" + pw + "x\n", true, false},
		{"terminal, no repeat", pw + "\n", true, false},
		{"empty input", "", false, false},
		{"empty line", "\n", false, false},
		{"too short", "short\n", false, false},
		{"too long", strings.Repeat("x", idms.MaxPasswordLen+1) + "\n", false, false},
		{"invalid UTF-8", "\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run(strings.NewReader(tc.in), &out, &errOut, tc.interactive)
			if strings.Contains(out.String()+errOut.String(), pw) {
				t.Fatal("the password was printed")
			}
			if !tc.ok {
				if code == 0 || out.Len() != 0 {
					t.Fatalf("exit %d, stdout %q", code, out.String())
				}
				return
			}
			lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
			if code != 0 || len(lines) != 1 || !idms.CheckPassword(lines[0], pw) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
			}
			if !strings.HasPrefix(lines[0], "pbkdf2-sha256$600000$") {
				t.Fatalf("hash %q", lines[0])
			}
			if !tc.interactive && errOut.Len() != 0 {
				t.Fatalf("stderr %q on a pipe", errOut.String())
			}
		})
	}
}
