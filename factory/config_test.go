// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package factory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/netx"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mcxcfg.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// dataDir is where the repository's example (and the deploy) keeps the TLS material and the IdMS users file.
const dataDir = "/var/lib/tossi-mcx/"

// withLocalCerts is the configuration file at path with dataDir moved to a temporary directory holding empty
// stand-ins for every file it names: the files must exist, the content is checked only when the server starts.
func withLocalCerts(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"certs/server.pem", "certs/server.key", "certs/idms-signing.key", "users.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return write(t, strings.ReplaceAll(string(raw), dataDir, dir+"/"))
}

// the example file in the repository loads as it is (its files moved to stand-ins)
func TestTheExampleConfigurationLoads(t *testing.T) {
	c, err := Load(withLocalCerts(t, "../config/mcxcfg.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cf := c.Configuration
	if ca := cf.ClientAccess; ca == nil || ca.Port != 5071 || ca.Bind != "0.0.0.0" || !strings.HasSuffix(ca.CertFile, "/server.pem") {
		t.Fatalf("clientAccess %+v", ca)
	}
	im := cf.IdMS
	if im == nil || im.Listen != "0.0.0.0:8443" || im.Issuer != "https://192.0.2.10:8443/idms" || im.Audience != "tossi-mcx" ||
		im.TokenLifetime != time.Hour || len(im.Clients) != 1 || im.Clients[0].ClientID != "tossi-mcx-android" ||
		im.Clients[0].RedirectURI != "org.tossi.mcx:/oauth2redirect" {
		t.Fatalf("idms %+v", im)
	}
	if cert, key := im.TLSFiles(cf.ClientAccess); cert != cf.ClientAccess.CertFile || key != cf.ClientAccess.KeyFile {
		t.Fatalf("idms TLS files %q %q, want the client access's", cert, key)
	}
	// the example names no site: a documentation address (RFC 5737), no groups, the PCF by its Service name
	if cf.Address != "192.0.2.10" || cf.Media.PortMin != 40000 || len(cf.Groups) != 0 {
		t.Fatalf("read %+v", cf)
	}
	if p, err := cf.Sip.TrustedPrefixes(); err != nil || len(p) != 1 || p[0].String() != "192.0.2.10/32" {
		t.Fatalf("trusted %v, %v", p, err)
	}
	if n := cf.N5; n == nil || n.PCF != "https://pcf.tossi-core.svc:29507" || n.CA == "" || n.Insecure || n.DNN != "" {
		t.Fatalf("n5 %+v", n)
	}
}

func TestDefaultsFillWhatIsLeftOut(t *testing.T) {
	c, err := Load(write(t, "configuration:\n  domain: mcx.example\n  address: 10.0.0.5\n"))
	if err != nil {
		t.Fatal(err)
	}
	cf := c.Configuration
	if cf.Sip.Port != 5070 || cf.Media.Bind != "0.0.0.0" || cf.Media.PortMin != 40000 || cf.Media.PortMax != 40999 ||
		cf.Psi.Mcptt != "mcptt" || c.Logger.Level != "info" {
		t.Fatalf("defaults %+v %+v", cf, c.Logger)
	}
}

func TestLoadReportsEveryProblemAtOnce(t *testing.T) {
	_, err := Load(write(t, `configuration:
  domain: "mcx example"
  address: 0.0.0.0
  sip: {transport: sctp, port: 70000, trusted: [192.168.1.111, 10.0.0.0/8, scscf]}
  media: {bind: everywhere, portMin: 100, portMax: 101}
  groups:
    - id: fire-team
      members: [sip:alice@mcx.example]
`))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{
		`configuration.domain "mcx example"`,
		`configuration.address "0.0.0.0"`,
		`configuration.sip.transport "sctp"`,
		`configuration.sip.port 70000`,
		`configuration.sip.trusted "scscf"`,
		`configuration.media.bind "everywhere"`,
		`configuration.media ports 100-101`,
		`configuration.groups: group 0 (fire-team): id:`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from:\n%v", want, err)
		}
	}
}

// without the two sections the client access and the IdMS are off, and nothing about them is checked
func TestClientAccessAndIdMSAreOffWhenAbsent(t *testing.T) {
	c, err := Load(write(t, "configuration:\n  domain: mcx.example\n  address: 10.0.0.5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Configuration.ClientAccess != nil || c.Configuration.IdMS != nil {
		t.Fatalf("on without being configured: %+v %+v", c.Configuration.ClientAccess, c.Configuration.IdMS)
	}
}

func TestClientAccessDefaults(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"c.pem", "c.key", "s.key", "u.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Load(write(t, `configuration:
  domain: mcx.example
  address: 10.0.0.5
  clientAccess: {certFile: `+dir+`/c.pem, keyFile: `+dir+`/c.key}
  idms:
    issuer: https://10.0.0.5:8443/idms
    signingKeyFile: `+dir+`/s.key
    usersFile: `+dir+`/u.yaml
    clients: [{clientId: app, redirectUri: "org.example:/cb"}]
`))
	if err != nil {
		t.Fatal(err)
	}
	ca, im := c.Configuration.ClientAccess, c.Configuration.IdMS
	if ca.Bind != "0.0.0.0" || ca.Port != 5071 || ca.FlowTimer != 0 || ca.MaxBindings != 0 {
		t.Fatalf("clientAccess defaults %+v", ca)
	}
	if im.Listen != "0.0.0.0:8443" || im.Audience != "tossi-mcx" || im.TokenLifetime != time.Hour {
		t.Fatalf("idms defaults %+v", im)
	}
	if got := c.Configuration.AppTCPMSS(); got != netx.DefaultMSS {
		t.Fatalf("AppTCPMSS %d, want the default %d", got, netx.DefaultMSS)
	}
	ca.TCPMSS = 1000
	if got := c.Configuration.AppTCPMSS(); got != 1000 {
		t.Fatalf("AppTCPMSS %d, want the configured 1000", got)
	}
	c.Configuration.ClientAccess = nil // only the IdMS: still the small default
	if got := c.Configuration.AppTCPMSS(); got != netx.DefaultMSS {
		t.Fatalf("AppTCPMSS without clientAccess %d, want %d", got, netx.DefaultMSS)
	}
}

func TestClientAccessAndIdMSProblemsAllReported(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(write(t, `configuration:
  domain: mcx.example
  address: 10.0.0.5
  sip: {transport: tcp, port: 5071}
  clientAccess: {bind: anywhere, port: 5071, certFile: /nonexistent/c.pem, keyFile: `+dir+`, flowTimer: 1s, maxBindings: -1, tcpMss: 9000}
  idms:
    listen: "0.0.0.0:5071"
    issuer: http://10.0.0.5:8443/idms/
    audience: tossi-mcx
    signingKeyFile: ""
    usersFile: /nonexistent/users.yaml
    tokenLifetime: 48h
    certFile: /nonexistent/i.pem
    clients:
      - {clientId: tossi-mcx, redirectUri: "org.example:/cb"}
      - {clientId: app, redirectUri: "relative/path"}
      - {clientId: app, redirectUri: "org.example:/cb#frag"}
`))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{
		`configuration.clientAccess.bind "anywhere"`,
		`configuration.clientAccess.port 5071: the IMS edge's TCP port already`,
		`configuration.clientAccess.certFile "/nonexistent/c.pem"`,
		`configuration.clientAccess.keyFile "` + dir + `": not a regular file`,
		`configuration.clientAccess.flowTimer 1s`,
		`configuration.clientAccess.maxBindings -1`,
		`configuration.clientAccess.tcpMss 9000: 536 to 1460`,
		`configuration.idms.listen "0.0.0.0:5071": the client access's port already`,
		`configuration.idms.issuer "http://10.0.0.5:8443/idms/"`,
		`configuration.idms.signingKeyFile: a file is needed`,
		`configuration.idms.usersFile "/nonexistent/users.yaml"`,
		`configuration.idms.tokenLifetime 48h0m0s`,
		`configuration.idms: certFile and keyFile go together`,
		`configuration.idms.clients[0].clientId "tossi-mcx": the same as the token audience`,
		`configuration.idms.clients[1].redirectUri "relative/path"`,
		`configuration.idms.clients[2].clientId "app": given twice`,
		`configuration.idms.clients[2].redirectUri "org.example:/cb#frag"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from:\n%v", want, err)
		}
	}
}

func TestClientAccessNeedsTheIdMS(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"c.pem", "c.key"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := Load(write(t, "configuration:\n  domain: mcx.example\n  address: 10.0.0.5\n  clientAccess: {certFile: "+dir+
		"/c.pem, keyFile: "+dir+"/c.key}\n"))
	if err == nil || !strings.Contains(err.Error(), "configuration.clientAccess needs configuration.idms") {
		t.Fatalf("clientAccess without idms: %v", err)
	}
	// and an IdMS alone needs its own certificate
	_, err = Load(write(t, "configuration:\n  domain: mcx.example\n  address: 10.0.0.5\n  idms: {issuer: \"https://10.0.0.5:8443/idms\"}\n"))
	if err == nil || !strings.Contains(err.Error(), "certFile and keyFile are needed") || !strings.Contains(err.Error(), "configuration.idms.clients: at least one") {
		t.Fatalf("idms alone: %v", err)
	}
}

// Media must leave from the address the phones were told (SDP c=), whatever interface the route to them uses.
func TestMediaBindsToTheAdvertisedAddressUnlessSetExplicitly(t *testing.T) {
	for _, tc := range []struct{ bind, address, want string }{
		{"0.0.0.0", "192.168.1.111", "192.168.1.111"},
		{"::", "192.168.1.111", "192.168.1.111"},
		{"", "192.168.1.111", "192.168.1.111"},
		{"10.0.0.7", "203.0.113.9", "10.0.0.7"}, // NAT in front: the operator names the local address
	} {
		c := Configuration{Address: tc.address, Media: Media{Bind: tc.bind}}
		if got := c.MediaBind().String(); got != tc.want {
			t.Errorf("bind %q address %q: media binds to %s, want %s", tc.bind, tc.address, got, tc.want)
		}
	}
}

// The example's mcdata section is read as written; a bad one is refused with every problem named.
func TestMCDataSection(t *testing.T) {
	c, err := Load(withLocalCerts(t, "../config/mcxcfg.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	d := c.Configuration.MCData
	if d == nil || d.MaxSDSBytes != 8192 || d.QueuePerUser != 200 || d.MessageTTL != 24*time.Hour ||
		!filepath.IsAbs(d.FilesDir) || !strings.HasSuffix(d.FilesDir, "/files") || d.MaxFileBytes != 50<<20 || d.FilesQuota != 2<<30 || d.FileTTL != 7*24*time.Hour {
		t.Fatalf("mcdata %+v", d)
	}
	_, err = Load(write(t, "configuration:\n  domain: mcx.example\n  address: 10.0.0.5\n"+
		"  mcdata: {filesDir: relative/files, maxSdsBytes: 70000, maxFileBytes: 10, filesQuota: 5}\n"))
	for _, want := range []string{"mcdata needs clientAccess and idms", "maxSdsBytes at most 65534", "filesDir \"relative/files\": an absolute path",
		"maxFileBytes is larger than filesQuota"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}
