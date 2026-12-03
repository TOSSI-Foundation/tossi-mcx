// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/pion/srtp/v3"
)

// The same fixed vectors are in the Android client's SrtpTest (core/.../media/SrtpTest.kt): the server's SRTP and
// the client's must give the same octets, through a rollover of the sequence number (65535 -> 0), and SRTCP from
// index 1. A library update that changes them fails here, not on a phone.
var (
	vectorRTP = [][2]string{ // plain, protected
		{"8080fffe000003e8cafebabe000102030405060708090a0b0c0d0e0f10111213", "8080fffe000003e8cafebabea7d9a0b04907be3ad0816eca4d9de5d58b4d6426705abd3c9b28e90ac8c0"},
		{"8000ffff00000488cafebabe101112131415161718191a1b1c1d1e1f20212223", "8000ffff00000488cafebabe11ab3140117cb928caa08249a2ba00ef61ec95373d17d6d97550e47d217a"},
		{"8000000000000528cafebabe202122232425262728292a2b2c2d2e2f30313233", "8000000000000528cafebabee823efac3c078c2364ffe79bf4710b6d48c9f85443a724fb08888cca31b5"},
		{"80000001000005c8cafebabe303132333435363738393a3b3c3d3e3f40414243", "80000001000005c8cafebabe8c230332d72c8caf51dc0ecc797a3c1005a9898f7eb67f923f5570248bc3"},
	}
	vectorRTCP = [][2]string{
		{"81cc0004112233444d4350540102030000000000", "81cc0004112233443aa754656afaf8fe83417614800000018786f299ead888d3a044"},
		{"81cc0004112233444d4350540102030100000000", "81cc000411223344c51e13676a42ef40319f796580000002b7aa19cb5485775e032b"},
	}
)

func vectorKey() (key, salt []byte) {
	key, salt = make([]byte, 16), make([]byte, 14)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range salt {
		salt[i] = 0xa0 + byte(i)
	}
	return key, salt
}

func TestSRTPVectors(t *testing.T) {
	key, salt := vectorKey()
	tx, err := srtp.CreateContext(key, salt, srtp.ProtectionProfileAes128CmHmacSha1_80)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := srtp.CreateContext(key, salt, srtp.ProtectionProfileAes128CmHmacSha1_80,
		srtp.SRTPReplayProtection(64), srtp.SRTCPReplayProtection(64))
	if err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i, v := range vectorRTP {
		plain, want := unhex(v[0]), unhex(v[1])
		got, err := tx.EncryptRTP(nil, plain, nil)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("RTP %d: got %x, %v", i, got, err)
		}
		back, err := rx.DecryptRTP(nil, want, nil)
		if err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("RTP %d back: %x, %v", i, back, err)
		}
	}
	for i, v := range vectorRTCP {
		plain, want := unhex(v[0]), unhex(v[1])
		got, err := tx.EncryptRTCP(nil, plain, nil)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("RTCP %d: got %x, %v", i, got, err)
		}
		back, err := rx.DecryptRTCP(nil, want, nil)
		if err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("RTCP %d back: %x, %v", i, back, err)
		}
	}
}
