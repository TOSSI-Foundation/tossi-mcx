// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package tlscert makes and loads TossiCore MCX's TLS material: its own CA (ECDSA P-256), the server certificate that
// CA signs for the client SIP access (TLS on 5071) and the IdMS (HTTPS on 8443), and the IdMS's JWT signing key. The
// MC clients pin the CA (ca.pem), so no public trust store is involved.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The files Generate writes into its directory.
const (
	CAFile         = "ca.pem"           // the CA certificate: public, bundled into the clients
	CAKeyFile      = "ca.key"           // the CA's private key: signs server certificates, nothing else
	ServerCertFile = "server.pem"       // the server certificate (leaf only; clients pin the CA)
	ServerKeyFile  = "server.key"       // its private key
	SigningKeyFile = "idms-signing.key" // the IdMS's ES256 JWT signing key
)

// Validity of what Generate makes.
const (
	CAValidity     = 5 * 365 * 24 * time.Hour
	ServerValidity = 365 * 24 * time.Hour
	backdate       = 5 * time.Minute // NotBefore a little in the past: a client clock slightly behind still accepts
)

// Modes of what Generate writes.
const (
	dirMode    os.FileMode = 0o700
	keyMode    os.FileMode = 0o600
	publicMode os.FileMode = 0o644
)

// Generate writes a new CA, a server certificate for hosts signed by it, and an IdMS signing key into dir: ca.pem,
// ca.key, server.pem, server.key, idms-signing.key. Every key is ECDSA P-256 in PKCS#8 PEM, mode 0600; the
// certificates are 0644; dir is made (or tightened) to 0700. hosts are the server's names: an IP address becomes an IP
// SAN, anything else a DNS SAN. Existing files are never overwritten unless force is set: a new CA would lock out every
// client that pinned the old one. Other files in dir (the IdMS users file) are left alone.
func Generate(dir string, hosts []string, force bool) error {
	ips, names, err := splitHosts(hosts)
	if err != nil {
		return err
	}
	if dir == "" {
		return errors.New("no output directory")
	}
	files := []string{CAFile, CAKeyFile, ServerCertFile, ServerKeyFile, SigningKeyFile}
	if !force {
		var present []string
		for _, f := range files {
			if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
				present = append(present, f)
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("checking %s: %w", f, err)
			}
		}
		if len(present) > 0 {
			return fmt.Errorf("%s already holds %s: not overwritten without force (a new CA locks out clients that pinned the old one)",
				dir, strings.Join(present, ", "))
		}
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("making %s: %w", dir, err)
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		return fmt.Errorf("restricting %s: %w", dir, err)
	}

	now := time.Now()
	caKey, caKeyPEM, err := newKey()
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          nil, // set below
		Subject:               pkix.Name{CommonName: "TossiCore MCX CA", Organization: []string{"TOSSI Foundation"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // signs leaves only
	}
	if caTmpl.SerialNumber, err = serial(); err != nil {
		return err
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("signing the CA certificate: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("reading back the CA certificate: %w", err)
	}

	srvKey, srvKeyPEM, err := newKey()
	if err != nil {
		return err
	}
	cn := hosts[0]
	srvTmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: strings.TrimSpace(cn), Organization: []string{"TOSSI Foundation"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(ServerValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           ips,
		DNSNames:              names,
	}
	if srvTmpl.SerialNumber, err = serial(); err != nil {
		return err
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("signing the server certificate: %w", err)
	}

	_, signPEM, err := newKey()
	if err != nil {
		return err
	}

	// keys first: a crash midway leaves no certificate whose key is missing
	for _, w := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{CAKeyFile, caKeyPEM, keyMode},
		{ServerKeyFile, srvKeyPEM, keyMode},
		{SigningKeyFile, signPEM, keyMode},
		{CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), publicMode},
		{ServerCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), publicMode},
	} {
		if err := writeFile(dir, w.name, w.data, w.mode, force); err != nil {
			return err
		}
	}
	return nil
}

// splitHosts sorts hosts ("192.0.2.10", "127.0.0.1", "mcx.example") into IP and DNS SANs, without duplicates.
func splitHosts(hosts []string) ([]net.IP, []string, error) {
	var ips []net.IP
	var names []string
	seen := map[string]bool{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if seen[strings.ToLower(h)] {
			continue
		}
		seen[strings.ToLower(h)] = true
		if ip := net.ParseIP(h); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
			}
			ips = append(ips, ip)
			continue
		}
		if strings.ContainsAny(h, " /\\:@*") {
			return nil, nil, fmt.Errorf("host %q: neither an IP address nor a DNS name", h)
		}
		names = append(names, strings.ToLower(h))
	}
	if len(ips) == 0 && len(names) == 0 {
		return nil, nil, errors.New("no host given for the server certificate")
	}
	return ips, names, nil
}

// newKey makes an ECDSA P-256 key and its PKCS#8 PEM.
func newKey() (*ecdsa.PrivateKey, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("making a P-256 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, fmt.Errorf("encoding a P-256 key: %w", err)
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// serial is a random 128-bit certificate serial number (RFC 5280 §4.1.2.2: positive, at most 20 octets).
func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("making a serial number: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}

// writeFile writes data to dir/name with mode: into a temporary file made with mode 0600 first, then renamed into
// place, so the file is never readable by others while being written and a symlink at name is replaced, not followed.
// Without force a file that appeared meanwhile is not replaced.
func writeFile(dir, name string, data []byte, mode os.FileMode, force bool) error {
	path := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // gone after the rename; cleans up on an error
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return fmt.Errorf("setting the mode of %s: %w", name, err)
	}
	if !force {
		if err := os.Link(tmpName, path); err != nil { // fails if path exists: no overwrite
			return fmt.Errorf("writing %s: %w", name, err)
		}
		return nil
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}

// ServerTLSConfig loads the server certificate and key into a TLS configuration that accepts TLS 1.3 only. It refuses
// a key file that group or others may read, and a certificate that is not valid now (expired: run mcx-certs -force,
// which also makes a new CA the clients must be given).
func ServerTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	fi, err := os.Stat(keyFile)
	if err != nil {
		return nil, fmt.Errorf("TLS key: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("TLS key %s is readable by group or others (mode %04o): chmod 600 it", keyFile, fi.Mode().Perm())
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("TLS certificate and key: %w", err)
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, fmt.Errorf("TLS certificate: %w", err)
		}
		pair.Leaf = leaf
	}
	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("TLS certificate %s is valid only from %s to %s", certFile,
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
	}, nil
}
