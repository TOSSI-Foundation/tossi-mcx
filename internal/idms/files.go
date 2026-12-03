// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package idms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// LoadUsersFile reads the IdMS users file (YAML, kept outside the repo, mode 0600):
//
//	users:
//	  - username: alice
//	    mcpttId: sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org
//	    passwordHash: pbkdf2-sha256$600000$...$...
//
// It refuses a file that group or others may access, unknown fields, weak or malformed hashes and duplicates. Its
// errors never quote a hash.
func LoadUsersFile(path string) ([]User, error) {
	b, err := readPrivateFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Users []struct {
			Username     string `yaml:"username"`
			MCPTTID      string `yaml:"mcpttId"`
			PasswordHash string `yaml:"passwordHash"`
		} `yaml:"users"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		var te *yaml.TypeError
		switch {
		case errors.Is(err, io.EOF):
			return nil, fmt.Errorf("idms: users file %s is empty", path)
		case errors.As(err, &te):
			// type errors can quote values; say only what shape is wanted
			return nil, fmt.Errorf("idms: users file %s: wrong structure, want users: [{username, mcpttId, passwordHash}]", path)
		default:
			return nil, fmt.Errorf("idms: users file %s: %v", path, err)
		}
	}
	// "users: []" is a deliberate empty list (a new site; the last user removed): no one signs in. A file without the
	// list ("users:" alone) is a mistake and is refused, like an empty file.
	if doc.Users == nil {
		return nil, fmt.Errorf("idms: users file %s has no users list (users: [] for none)", path)
	}
	users := make([]User, len(doc.Users))
	for n, u := range doc.Users {
		users[n] = User{Username: u.Username, MCPTTID: u.MCPTTID, PasswordHash: u.PasswordHash}
	}
	if err := checkUsers(users); err != nil {
		return nil, fmt.Errorf("users file %s: %w", path, err)
	}
	return users, nil
}

// LoadSigningKey reads the JWT signing key: an EC P-256 private key, PKCS#8 PEM ("PRIVATE KEY"; SEC 1 "EC PRIVATE
// KEY" is accepted too), in a file only its owner may access.
func LoadSigningKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := readPrivateFile(path, 64<<10)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("idms: signing key %s: no PEM block", path)
	}
	defer clear(block.Bytes)
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("idms: signing key %s: PEM type %q is not a private key", path, block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("idms: signing key %s: cannot parse the key", path)
	}
	ek, ok := key.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, fmt.Errorf("idms: signing key %s: not an EC P-256 key", path)
	}
	return ek, nil
}

// readPrivateFile reads a regular file of at most limit bytes that group and others have no access to. The mode is
// checked on the opened file, so a swap between check and read does not help.
func readPrivateFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("idms: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("idms: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("idms: %s is not a regular file", path)
	}
	if perm := st.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("idms: %s has mode %04o: group/others must have no access (chmod 600)", path, perm)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("idms: %w", err)
	}
	if int64(len(b)) > limit {
		clear(b)
		return nil, fmt.Errorf("idms: %s is larger than %d bytes", path, limit)
	}
	return b, nil
}
