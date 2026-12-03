// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pion/srtp/v3"
)

// SRTP for the app members (hop by hop): each side sends with its own key, given in its SDP (SDES, RFC 4568), which
// the signalling carries over TLS only. The server decrypts a member's voice and floor control with the member's key
// and sends each member's with a key of its own for that member, so no key is shared by two senders. A member
// without keys (the IMS path) gets the clear streams, converted per member.

// SuiteAES128HMAC80 is the one crypto suite served: AES-128 counter mode, HMAC-SHA1 80-bit tag (RFC 4568 §6.2.1).
const SuiteAES128HMAC80 = "AES_CM_128_HMAC_SHA1_80"

const (
	srtpKeyLen  = 16
	srtpSaltLen = 14
)

// Crypto is one a=crypto attribute: its tag, the suite, and the master key and salt.
type Crypto struct {
	Tag  int
	Key  []byte // 16 bytes
	Salt []byte // 14 bytes
}

// ParseCrypto reads "1 AES_CM_128_HMAC_SHA1_80 inline:<base64 key||salt>[|lifetime][|MKI:len]". Only that suite is
// taken; an MKI (one key at a time here) is refused.
func ParseCrypto(v string) (*Crypto, error) {
	f := strings.Fields(v)
	if len(f) < 3 {
		return nil, errors.New("a=crypto: tag, suite and key params are needed")
	}
	tag, err := strconv.Atoi(f[0])
	if err != nil || tag < 0 || tag > 999999999 {
		return nil, fmt.Errorf("a=crypto tag %q", f[0])
	}
	if f[1] != SuiteAES128HMAC80 {
		return nil, fmt.Errorf("a=crypto suite %s not served", f[1])
	}
	params, ok := strings.CutPrefix(f[2], "inline:")
	if !ok {
		return nil, errors.New("a=crypto: key method must be inline")
	}
	parts := strings.Split(params, "|")
	if len(parts) > 2 || (len(parts) == 2 && strings.Contains(parts[1], ":")) {
		return nil, errors.New("a=crypto: MKI not served")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(raw) != srtpKeyLen+srtpSaltLen {
		return nil, errors.New("a=crypto: the key and salt must be 30 bytes, base64")
	}
	return &Crypto{Tag: tag, Key: raw[:srtpKeyLen], Salt: raw[srtpKeyLen:]}, nil
}

// String is the a=crypto value (after "a=crypto:").
func (c *Crypto) String() string {
	return fmt.Sprintf("%d %s inline:%s", c.Tag, SuiteAES128HMAC80,
		base64.StdEncoding.EncodeToString(append(append([]byte(nil), c.Key...), c.Salt...)))
}

// newCrypto is a fresh random key and salt, answering the offer's tag.
func newCrypto(tag int) (*Crypto, error) {
	b := make([]byte, srtpKeyLen+srtpSaltLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Crypto{Tag: tag, Key: b[:srtpKeyLen], Salt: b[srtpKeyLen:]}, nil
}

// srtpPair is one stream's two contexts: rx decrypts what the member sends (their key, with replay protection), tx
// encrypts what the server sends them (its key for them).
type srtpPair struct {
	rx, tx *srtp.Context
}

func newPair(theirs, ours *Crypto) (*srtpPair, error) {
	rx, err := srtp.CreateContext(theirs.Key, theirs.Salt, srtp.ProtectionProfileAes128CmHmacSha1_80,
		srtp.SRTPReplayProtection(64), srtp.SRTCPReplayProtection(64))
	if err != nil {
		return nil, err
	}
	tx, err := srtp.CreateContext(ours.Key, ours.Salt, srtp.ProtectionProfileAes128CmHmacSha1_80)
	if err != nil {
		return nil, err
	}
	return &srtpPair{rx: rx, tx: tx}, nil
}

func isRTPProfile(p string) bool {
	switch p {
	case "RTP/AVP", "RTP/AVPF", "RTP/SAVP", "RTP/SAVPF":
		return true
	}
	return false
}
