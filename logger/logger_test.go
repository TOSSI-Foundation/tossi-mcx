// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package logger

import "testing"

func TestMaskIdentity(t *testing.T) {
	for in, want := range map[string]string{
		"sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org": "sip:***7487@ims.mnc001.mcc001.3gppnetwork.org",
		"tel:+919876543210": "tel:***3210",
		"sip:ab@x":          "sip:***@x",
		"no-scheme-1234567": "***4567",
		"":                  "-",
	} {
		if got := MaskIdentity(in); got != want {
			t.Errorf("MaskIdentity(%q) = %q, want %q", in, got, want)
		}
	}
}
