// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, name, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHashAndCheckPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery staple") // the real cost, once
	if err != nil {
		t.Fatal(err)
	}
	iter, salt, key, err := parseHash(h)
	if err != nil || iter != DefaultIterations || len(salt) != saltLen || len(key) != keyLen || !strings.HasPrefix(h, "pbkdf2-sha256$600000$") {
		t.Fatalf("hash %q: %v", h, err)
	}
	if !CheckPassword(h, "correct horse battery staple") || CheckPassword(h, "correct horse battery stapl") || CheckPassword(h, "") {
		t.Fatal("CheckPassword wrong")
	}
	a, b := mustHash(t, "same"), mustHash(t, "same")
	if a == b {
		t.Fatal("two hashes of one password are equal: no salt")
	}
	// padded base64 is accepted when reading
	parts := strings.Split(a, "$")
	if !CheckPassword(parts[0]+"$"+parts[1]+"$"+parts[2]+"==$"+parts[3]+"=", "same") {
		t.Fatal("padded hash refused")
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("empty password hashed")
	}
	if _, err := HashPassword(strings.Repeat("x", MaxPasswordLen+1)); err == nil {
		t.Fatal("too long password hashed")
	}
}

func TestMalformedHashesNeverMatch(t *testing.T) {
	good := mustHash(t, "pw")
	p := strings.Split(good, "$")
	for name, h := range map[string]string{
		"empty":           "",
		"plain":           "pw",
		"other scheme":    "pbkdf2-sha1$" + p[1] + "$" + p[2] + "$" + p[3],
		"too few fields":  p[0] + "$" + p[1] + "$" + p[2],
		"too many fields": good + "$x",
		"weak iterations": p[0] + "$999$" + p[2] + "$" + p[3],
		"huge iterations": p[0] + "$99999999$" + p[2] + "$" + p[3],
		"signed number":   p[0] + "$+1000$" + p[2] + "$" + p[3],
		"short salt":      p[0] + "$" + p[1] + "$AAAA$" + p[3],
		"short key":       p[0] + "$" + p[1] + "$" + p[2] + "$AAAA",
		"bad base64":      p[0] + "$" + p[1] + "$" + p[2] + "$" + p[3][:10] + "!" + p[3][11:],
		"newline":         p[0] + "$" + p[1] + "$" + p[2] + "$" + p[3][:10] + "\n" + p[3][10:],
	} {
		if CheckPassword(h, "pw") {
			t.Errorf("%s: matched", name)
		}
	}
}

func TestLoadUsersFile(t *testing.T) {
	h := mustHash(t, alicePass)
	good := "users:\n  - username: alice\n    mcpttId: " + aliceMCPTT + "\n    passwordHash: " + h + "\n" +
		"  - username: bob\n    mcpttId: " + bobMCPTT + "\n    passwordHash: " + mustHash(t, bobPass) + "\n"
	users, err := LoadUsersFile(writeFile(t, "users.yaml", good, 0o600))
	if err != nil || len(users) != 2 || users[0] != (User{"alice", aliceMCPTT, h}) {
		t.Fatalf("load: %v %+v", err, users)
	}
	if _, err := LoadUsersFile(writeFile(t, "users.yaml", good, 0o400)); err != nil {
		t.Fatalf("0400 refused: %v", err)
	}
	for name, tc := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"group readable":  {good, 0o640},
		"other readable":  {good, 0o604},
		"group writable":  {good, 0o620},
		"empty":           {"", 0o600},
		"no users list":   {"users:\n", 0o600},
		"not yaml":        {"users: [\n", 0o600},
		"unknown field":   {"users:\n  - username: alice\n    mcpttId: " + aliceMCPTT + "\n    passwordHash: " + h + "\n    password: x\n", 0o600},
		"wrong shape":     {"users:\n  username: alice\n  passwordHash: " + h + "\n", 0o600},
		"duplicate":       {good + "  - username: alice\n    mcpttId: sip:x@y\n    passwordHash: " + h + "\n", 0o600},
		"weak hash":       {"users:\n  - username: a\n    mcpttId: sip:a@b\n    passwordHash: pbkdf2-sha256$1$AAAAAAAAAAAAAAAAAAAAAA$" + strings.Repeat("A", 43) + "\n", 0o600},
		"plain password":  {"users:\n  - username: a\n    mcpttId: sip:a@b\n    passwordHash: " + alicePass + "\n", 0o600},
		"mcptt id no sip": {"users:\n  - username: a\n    mcpttId: 001010100007488\n    passwordHash: " + h + "\n", 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadUsersFile(writeFile(t, "users.yaml", tc.body, tc.mode))
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), h) || strings.Contains(err.Error(), alicePass) {
				t.Fatalf("error leaks a secret: %v", err)
			}
		})
	}
	if _, err := LoadUsersFile(t.TempDir()); err == nil {
		t.Fatal("directory accepted")
	}
	if _, err := LoadUsersFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestLoadSigningKey(t *testing.T) {
	key := newKey(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	got, err := LoadSigningKey(writeFile(t, "idms-signing.key", pkcs8PEM, 0o600))
	if err != nil || !got.Equal(key) {
		t.Fatalf("PKCS#8: %v", err)
	}
	sec1, _ := x509.MarshalECPrivateKey(key)
	if got, err := LoadSigningKey(writeFile(t, "k", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})), 0o600)); err != nil || !got.Equal(key) {
		t.Fatalf("SEC 1: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384der, _ := x509.MarshalPKCS8PrivateKey(p384)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsader, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	pubder, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	for name, tc := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"world readable": {pkcs8PEM, 0o644},
		"group readable": {pkcs8PEM, 0o640},
		"not PEM":        {"hello", 0o600},
		"P-384":          {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384der})), 0o600},
		"RSA":            {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsader})), 0o600},
		"public key":     {string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubder})), 0o600},
		"garbage DER":    {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("xx")})), 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadSigningKey(writeFile(t, "k", tc.body, tc.mode)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// An explicit empty list is a site with no users yet (or the last one removed): loaded, and no one can sign in.
func TestAnExplicitEmptyUsersListIsNoUsers(t *testing.T) {
	users, err := LoadUsersFile(writeFile(t, "users.yaml", "users: []\n", 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 0 {
		t.Fatalf("%d users from an empty list", len(users))
	}
}

// A site with no users yet: the IdMS starts, and a sign-in is refused (no code is issued).
func TestTheIdMSStartsWithNoUsersAndRefusesEverySignIn(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	cfg := testConfig(t, clock, newKey(t))
	cfg.Users = nil
	cfg.UsersFile = writeFile(t, "users.yaml", "users: []\n", 0o600)
	i, err := New(cfg)
	if err != nil {
		t.Fatalf("no users refused at start: %v", err)
	}
	e := &env{t: t, idms: i, h: i.Handler(), clock: clock}
	_, challenge := pkcePair(t)
	rec := e.postForm("/idms/authorize", "192.0.2.10", authParams(challenge, "alice", alicePass))
	if strings.Contains(rec.Header().Get("Location"), "code=") {
		t.Fatal("a sign-in with no users issued a code")
	}
}
