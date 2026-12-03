// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/tlscert"
)

func TestRunWritesAndKeeps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out, errOut bytes.Buffer
	if err := run([]string{"-out", dir, "-host", "192.168.1.111,127.0.0.1", "-host", "mcx.example"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "192.168.1.111,127.0.0.1,mcx.example") {
		t.Errorf("output %q does not name the hosts", out.String())
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("key material printed")
	}
	for _, f := range []string{tlscert.CAFile, tlscert.CAKeyFile, tlscert.ServerCertFile, tlscert.ServerKeyFile, tlscert.SigningKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Error(err)
		}
	}
	before, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile))
	if err := run([]string{"-out", dir, "-host", "127.0.0.1"}, &out, &errOut); err == nil {
		t.Fatal("a second run without -force overwrote")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile)); !bytes.Equal(before, after) {
		t.Fatal("the CA changed")
	}
	if err := run([]string{"-out", dir, "-host", "127.0.0.1", "-force"}, &out, &errOut); err != nil {
		t.Fatalf("-force: %v", err)
	}
}

func TestRunNeedsOutAndHost(t *testing.T) {
	var out, errOut bytes.Buffer
	for _, args := range [][]string{{}, {"-out", t.TempDir()}, {"-host", "127.0.0.1"}, {"-out", t.TempDir(), "-host", "127.0.0.1", "extra"}} {
		if err := run(args, &out, &errOut); err == nil {
			t.Errorf("args %q accepted", args)
		}
	}
}

// -keep: a deployed server's every start runs mcx-certs first; existing material is success and stays byte for byte,
// a partial set (a file lost) is still refused rather than half replaced.
func TestKeepIsSuccessAndChangesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out, errOut bytes.Buffer
	if err := run([]string{"-out", dir, "-host", "127.0.0.1", "-keep"}, &out, &errOut); err != nil {
		t.Fatalf("first start: %v", err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile))
	out.Reset()
	if err := run([]string{"-out", dir, "-host", "127.0.0.1", "-keep"}, &out, &errOut); err != nil {
		t.Fatalf("a restart with -keep failed: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile)); !bytes.Equal(before, after) {
		t.Fatal("the CA changed")
	}
	if !strings.Contains(out.String(), "kept") {
		t.Errorf("output %q does not say the material was kept", out.String())
	}
	if err := os.Remove(filepath.Join(dir, tlscert.ServerKeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-out", dir, "-host", "127.0.0.1", "-keep"}, &out, &errOut); err == nil {
		t.Fatal("a partial set was accepted")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, tlscert.CAFile)); !bytes.Equal(before, after) {
		t.Fatal("the CA changed")
	}
}
