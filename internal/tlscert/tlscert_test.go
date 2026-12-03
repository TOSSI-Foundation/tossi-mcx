// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatalf("%s: no CERTIFICATE PEM block", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readKey(t *testing.T, path string) *ecdsa.PrivateKey {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		t.Fatalf("%s: no PKCS#8 PRIVATE KEY PEM block", filepath.Base(path))
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		t.Fatalf("%s: not an ECDSA P-256 key", filepath.Base(path))
	}
	return ek
}

func TestGenerateWritesTheFilesWithTheirModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if err := Generate(dir, []string{"127.0.0.1", "mcx.example", "127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %04o, want 0700", fi.Mode().Perm())
	}
	for name, mode := range map[string]os.FileMode{CAFile: 0o644, CAKeyFile: 0o600, ServerCertFile: 0o644, ServerKeyFile: 0o600, SigningKeyFile: 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("%s mode %04o, want %04o", name, fi.Mode().Perm(), mode)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 5 {
		t.Errorf("%d files in dir, want 5 (no temporary files left)", len(entries))
	}

	ca := readCert(t, filepath.Join(dir, CAFile))
	srv := readCert(t, filepath.Join(dir, ServerCertFile))
	if !ca.IsCA || !ca.MaxPathLenZero || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Errorf("CA: IsCA %v MaxPathLenZero %v KeyUsage %v", ca.IsCA, ca.MaxPathLenZero, ca.KeyUsage)
	}
	if d := ca.NotAfter.Sub(ca.NotBefore); d < CAValidity || d > CAValidity+time.Hour {
		t.Errorf("CA valid for %v, want 5 years", d)
	}
	if d := srv.NotAfter.Sub(srv.NotBefore); d < ServerValidity || d > ServerValidity+time.Hour {
		t.Errorf("server valid for %v, want 1 year", d)
	}
	if srv.IsCA || len(srv.ExtKeyUsage) != 1 || srv.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("server: IsCA %v EKU %v, want a serverAuth leaf", srv.IsCA, srv.ExtKeyUsage)
	}
	if len(srv.IPAddresses) != 1 || !srv.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("server IP SANs %v, want [127.0.0.1] (duplicates dropped)", srv.IPAddresses)
	}
	if len(srv.DNSNames) != 1 || srv.DNSNames[0] != "mcx.example" {
		t.Errorf("server DNS SANs %v", srv.DNSNames)
	}
	if srv.PublicKeyAlgorithm != x509.ECDSA || ca.PublicKeyAlgorithm != x509.ECDSA {
		t.Error("not ECDSA certificates")
	}

	// the chain verifies for the IP, as a pinning client checks it: the CA as the only root
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, host := range []string{"127.0.0.1", "mcx.example"} {
		if _, err := srv.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Errorf("server certificate for %s: %v", host, err)
		}
	}
	if _, err := srv.Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.168.1.112"}); err == nil {
		t.Error("server certificate verified for an IP it was not made for")
	}
	if _, err := srv.Verify(x509.VerifyOptions{DNSName: "127.0.0.1"}); err == nil {
		t.Error("server certificate verified without the CA")
	}

	// keys match their certificates; the signing key is its own
	caKey, srvKey, signKey := readKey(t, filepath.Join(dir, CAKeyFile)), readKey(t, filepath.Join(dir, ServerKeyFile)),
		readKey(t, filepath.Join(dir, SigningKeyFile))
	if !caKey.PublicKey.Equal(ca.PublicKey) || !srvKey.PublicKey.Equal(srv.PublicKey) {
		t.Error("a key does not match its certificate")
	}
	if signKey.Equal(caKey) || signKey.Equal(srvKey) {
		t.Error("the signing key is reused")
	}
}

func TestGenerateDoesNotOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	if err := Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, CAKeyFile))
	err := Generate(dir, []string{"127.0.0.1"}, false)
	if err == nil || !strings.Contains(err.Error(), "not overwritten") {
		t.Fatalf("second Generate: %v, want a refusal", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, CAKeyFile)); string(after) != string(before) {
		t.Fatal("the CA key changed without force")
	}
	if err := Generate(dir, []string{"127.0.0.1"}, true); err != nil {
		t.Fatalf("Generate with force: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, CAKeyFile)); string(after) == string(before) {
		t.Fatal("force did not make a new CA key")
	}
	fi, _ := os.Stat(filepath.Join(dir, CAKeyFile))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("CA key mode after force %04o", fi.Mode().Perm())
	}

	// other files in the directory (the IdMS users file) survive and do not block
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "users.yaml"), []byte("users: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Generate(other, []string{"127.0.0.1"}, false); err != nil {
		t.Fatalf("Generate beside users.yaml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "users.yaml")); err != nil {
		t.Fatal("users.yaml removed")
	}
}

func TestGenerateRefusesBadHosts(t *testing.T) {
	for _, hosts := range [][]string{nil, {""}, {" "}, {"bad host"}, {"a/b"}} {
		if err := Generate(t.TempDir(), hosts, false); err == nil {
			t.Errorf("hosts %q accepted", hosts)
		}
	}
}

func TestServerTLSConfigIsTLS13Only(t *testing.T) {
	dir := t.TempDir()
	if err := Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	cfg, err := ServerTLSConfig(filepath.Join(dir, ServerCertFile), filepath.Join(dir, ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion %x", cfg.MinVersion)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(readCert(t, filepath.Join(dir, CAFile)))

	c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatalf("TLS 1.3 client with the pinned CA: %v", err)
	}
	if v := c.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Errorf("negotiated %x, want TLS 1.3", v)
	}
	c.Close()

	if c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MaxVersion: tls.VersionTLS12}); err == nil {
		c.Close()
		t.Error("a TLS 1.2 client was accepted")
	}
	if c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: "127.0.0.1"}); err == nil {
		c.Close()
		t.Error("a client without the CA verified the server")
	}
}

func TestServerTLSConfigRefusesAReadableKey(t *testing.T) {
	dir := t.TempDir()
	if err := Generate(dir, []string{"127.0.0.1"}, false); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, ServerKeyFile)
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ServerTLSConfig(filepath.Join(dir, ServerCertFile), key); err == nil {
		t.Fatal("a world-readable key was loaded")
	}
	if _, err := ServerTLSConfig(filepath.Join(dir, ServerCertFile), filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("a missing key was loaded")
	}
}
