// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
)

// Password hashes: pbkdf2-sha256$<iterations>$<b64 salt>$<b64 key>, PBKDF2-HMAC-SHA256 (RFC 8018), standard base64
// without padding (padding is accepted when reading).
const (
	DefaultIterations = 600000 // OWASP 2023 minimum for PBKDF2-HMAC-SHA256
	hashScheme        = "pbkdf2-sha256"
	saltLen           = 16
	keyLen            = 32
	maxIterations     = 10_000_000 // a crafted users file must not make one login cost minutes
)

// minIterations is the weakest hash accepted. Only this package's tests lower it, to keep them fast.
var minIterations = DefaultIterations

// kdfRuns counts key derivations; tests use it to prove an unknown username pays for one too.
var kdfRuns atomic.Uint64

var errBadHash = errors.New("not a pbkdf2-sha256 hash")

// HashPassword hashes pw with a fresh 16-byte salt and DefaultIterations.
func HashPassword(pw string) (string, error) { return hashPassword(pw, DefaultIterations) }

func hashPassword(pw string, iter int) (string, error) {
	if pw == "" || len(pw) > MaxPasswordLen {
		return "", fmt.Errorf("idms: password must be 1-%d bytes", MaxPasswordLen)
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := derive(pw, salt, iter, keyLen)
	if err != nil {
		return "", err
	}
	return formatHash(iter, salt, key), nil
}

// CheckPassword reports whether pw matches hash, comparing in constant time. A malformed or too weak hash never
// matches.
func CheckPassword(hash, pw string) bool {
	iter, salt, want, err := parseHash(hash)
	if err != nil || len(pw) > MaxPasswordLen {
		return false
	}
	got, err := derive(pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func derive(pw string, salt []byte, iter, n int) ([]byte, error) {
	kdfRuns.Add(1)
	return pbkdf2.Key(sha256.New, pw, salt, iter, n)
}

func formatHash(iter int, salt, key []byte) string {
	return hashScheme + "$" + strconv.Itoa(iter) + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(key)
}

// parseHash splits and checks a hash. Its errors never quote the hash.
func parseHash(h string) (iter int, salt, key []byte, err error) {
	parts := strings.Split(h, "$")
	if len(parts) != 4 || parts[0] != hashScheme {
		return 0, nil, nil, errBadHash
	}
	if parts[1] == "" || strings.Trim(parts[1], "0123456789") != "" || len(parts[1]) > 9 {
		return 0, nil, nil, errors.New("iterations is not a number")
	}
	iter, _ = strconv.Atoi(parts[1])
	if iter < minIterations || iter > maxIterations {
		return 0, nil, nil, fmt.Errorf("iterations must be %d-%d", minIterations, maxIterations)
	}
	if salt, err = b64stdDecode(parts[2]); err != nil || len(salt) < saltLen {
		return 0, nil, nil, fmt.Errorf("salt must be at least %d bytes of base64", saltLen)
	}
	if key, err = b64stdDecode(parts[3]); err != nil || len(key) != keyLen {
		return 0, nil, nil, fmt.Errorf("key must be %d bytes of base64", keyLen)
	}
	return iter, salt, key, nil
}

func b64stdDecode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errBadHash
	}
	return base64.RawStdEncoding.Strict().DecodeString(strings.TrimRight(s, "="))
}

// dummyHash is a well-formed hash of nothing anyone knows, at iter iterations: checking a password against it costs
// the same as against a real one.
func dummyHash(iter int) (string, error) {
	salt, key := make([]byte, saltLen), make([]byte, keyLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return formatHash(iter, salt, key), nil
}
