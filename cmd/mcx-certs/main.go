// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Command mcx-certs makes TossiCore MCX's TLS material once: its CA, the server certificate for the client SIP access
// and the IdMS, and the IdMS's JWT signing key (internal/tlscert). It prints the files it wrote, never their contents.
//
//	mcx-certs -out /var/lib/tossi-mcx/certs -host 192.0.2.10,127.0.0.1
//
// Existing files are kept unless -force is given: a new CA locks out every client that pinned the old one.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
)

// hostList is a -host flag that may repeat and may hold a comma list.
type hostList []string

func (h *hostList) String() string { return strings.Join(*h, ",") }

func (h *hostList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*h = append(*h, p)
		}
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "mcx-certs:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mcx-certs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "directory to write into (made 0700)")
	var hosts hostList
	fs.Var(&hosts, "host", "the server's IP address or DNS name for the certificate; repeat it or give a comma list")
	force := fs.Bool("force", false, "replace existing files (a new CA: every client must be given the new ca.pem)")
	keep := fs.Bool("keep", false, "existing material is kept and is success (a server's restart); a partial set is refused")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	if len(hosts) == 0 {
		return errors.New("-host is required")
	}
	// every start of a deployed server runs this first: what it made on the first start is kept, untouched
	if *keep && !*force && haveAll(*out) {
		fmt.Fprintf(stdout, "TLS material kept in %s (never replaced without -force)\n", *out)
		return nil
	}
	if err := tlscert.Generate(*out, hosts, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "TLS material written to %s for %s\n", *out, hosts.String())
	for _, f := range materialFiles {
		fi, err := os.Stat(filepath.Join(*out, f))
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  %-17s %04o\n", f, fi.Mode().Perm())
	}
	return nil
}

// haveAll reports whether dir holds every file of the TLS material.
func haveAll(dir string) bool {
	for _, f := range materialFiles {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return false
		}
	}
	return true
}

var materialFiles = []string{tlscert.CAFile, tlscert.CAKeyFile, tlscert.ServerCertFile, tlscert.ServerKeyFile, tlscert.SigningKeyFile}
