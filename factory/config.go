// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package factory reads TossiCore MCX's configuration file (YAML) and checks it.
package factory

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/netx"
	"gopkg.in/yaml.v3"
)

// Config is the whole file.
type Config struct {
	Configuration Configuration `yaml:"configuration"`
	Logger        Logger        `yaml:"logger"`
}

// Configuration is what TossiCore MCX serves and where.
type Configuration struct {
	// Domain is the IMS home domain the MC services live in: ims.mnc001.mcc001.3gppnetwork.org
	Domain string `yaml:"domain"`
	// Address is where the IMS and the phones reach TossiCore MCX: the Contact of its SIP answers and the address of
	// its SDP answers. An IP address.
	Address string `yaml:"address"`
	Sip     Sip    `yaml:"sip"`
	// Psi holds the user part of each MC service's public service identity (TS 23.379 §5.3): mcptt -> sip:mcptt@<domain>
	Psi   Psi   `yaml:"psi"`
	Media Media `yaml:"media"`
	// Groups are the MC groups served, until a group management server provides them.
	Groups []Group `yaml:"groups"`
	// GroupsFile, when set, is the live list of groups (mcx-groups edits it; the server reads it again when it
	// changes). The first start creates it from Groups above; from then on the file is the list.
	GroupsFile string `yaml:"groupsFile"`
	// ClientAccess is TossiCore MCX's own SIP access for MC client apps (SIP over TLS, Bearer tokens): off when absent.
	ClientAccess *ClientAccess `yaml:"clientAccess"`
	// IdMS is the identity management server the apps log in to (OIDC code + PKCE over HTTPS): off when absent.
	IdMS *IdMS `yaml:"idms"`
	// N5, when set, makes TossiCore MCX an AF towards the PCF: mission critical QoS (5QI 65 voice, 69 signalling)
	// for the apps on the client access. Off when absent.
	N5 *N5 `yaml:"n5"`
	// MCData, when set, serves short data messages and file distribution to the apps (internal/mcdata) on the
	// client access, with the files on the IdMS's HTTPS port. Off when absent.
	MCData *MCData `yaml:"mcdata"`
}

// MCData bounds the data service. Zero values take the service's defaults.
type MCData struct {
	MaxSDSBytes  int           `yaml:"maxSdsBytes"`  // user data in one short message: 8192 (anything larger goes as a file)
	QueuePerUser int           `yaml:"queuePerUser"` // messages waiting for one signed-out user: 200
	MessageTTL   time.Duration `yaml:"messageTtl"`   // how long a message waits for its recipient: 24h
	FilesDir     string        `yaml:"filesDir"`     // where uploaded files are kept (made 0700); "" = no file distribution
	MaxFileBytes int64         `yaml:"maxFileBytes"` // one file: 52428800 (50 MiB)
	FilesQuota   int64         `yaml:"filesQuota"`   // all files together: 2147483648 (2 GiB)
	FileTTL      time.Duration `yaml:"fileTtl"`      // how long a file is kept: 168h
}

// ClientAccess is the client SIP access (internal/edge/clientedge): SIP over TLS 1.3, one flow per app, every REGISTER
// and INVITE authorised by an IdMS access token. It needs the idms section (whose Verifier checks the tokens).
type ClientAccess struct {
	Bind     string `yaml:"bind"`     // address to listen on: 0.0.0.0
	Port     int    `yaml:"port"`     // 5071
	CertFile string `yaml:"certFile"` // the server certificate (PEM) the MCX CA signed: /var/lib/tossi-mcx/certs/server.pem
	KeyFile  string `yaml:"keyFile"`  // its private key, mode 0600
	// FlowTimer is the keep-alive interval told to apps (RFC 5626 Flow-Timer): "120s". 0 = the edge's default.
	FlowTimer time.Duration `yaml:"flowTimer"`
	// MaxBindings is how many apps may be registered at once. 0 = the edge's default (1000).
	MaxBindings int `yaml:"maxBindings"`
	// TCPMSS is the TCP maximum segment size announced to apps on this port and the IdMS's (internal/netx): small
	// enough that a phone's segments fit the RAN and GTP-U tunnel. 0 = netx.DefaultMSS (1200).
	TCPMSS int `yaml:"tcpMss"`
	// AllowClearMedia lets apps send voice and floor control in the clear (debugging only). Off: SRTP is required.
	AllowClearMedia bool `yaml:"allowClearMedia"`
}

// AppTCPMSS is the MSS for the ports the MCX app connects to (client SIP and IdMS): the configured one, else
// netx.DefaultMSS, also when only the IdMS is configured.
func (c *Configuration) AppTCPMSS() int {
	if c.ClientAccess != nil && c.ClientAccess.TCPMSS != 0 {
		return c.ClientAccess.TCPMSS
	}
	return netx.DefaultMSS
}

// IdMS is the identity management server (internal/idms), shaped after TS 33.180: its own HTTPS listener, serving
// under the issuer's path.
type IdMS struct {
	Listen         string        `yaml:"listen"`         // 0.0.0.0:8443
	Issuer         string        `yaml:"issuer"`         // https://192.0.2.10:8443/idms: the iss of its tokens and the base of its routes
	Audience       string        `yaml:"audience"`       // the aud of access tokens: tossi-mcx
	SigningKeyFile string        `yaml:"signingKeyFile"` // EC P-256 PKCS#8 PEM, mode 0600 (cmd/mcx-certs makes it)
	KeyID          string        `yaml:"keyId"`          // the kid of its tokens; empty = the key's RFC 7638 thumbprint
	UsersFile      string        `yaml:"usersFile"`      // users: [{username, mcpttId, passwordHash}], mode 0600; read again when it changes (mcx-users)
	TokenLifetime  time.Duration `yaml:"tokenLifetime"`  // "1h" (the default); 1m to 12h
	// RefreshFile keeps the refresh tokens (their hashes) across restarts; empty = idms-refresh.json beside the users file.
	RefreshFile        string        `yaml:"refreshFile"`
	RefreshLifetime    time.Duration `yaml:"refreshLifetime"`    // "720h" (30 days, the default): an unused refresh token's life
	RefreshMaxLifetime time.Duration `yaml:"refreshMaxLifetime"` // "2160h" (90 days, the default): a sign-in's longest life
	// CertFile and KeyFile are the HTTPS certificate and key; left out, the clientAccess ones.
	CertFile string       `yaml:"certFile"`
	KeyFile  string       `yaml:"keyFile"`
	Clients  []IdMSClient `yaml:"clients"` // the OAuth clients (public native apps)
}

// RefreshTokensFile is where the refresh-token table is kept: refreshFile, or idms-refresh.json beside the users file.
func (im *IdMS) RefreshTokensFile() string {
	if im.RefreshFile != "" {
		return im.RefreshFile
	}
	return filepath.Join(filepath.Dir(im.UsersFile), "idms-refresh.json")
}

// N5 is where the PCF is and where it sends its notifications (internal/n5).
type N5 struct {
	PCF         string `yaml:"pcf"`         // the PCF's apiRoot: https://pcf.tossi-core.svc:29507 (its Service name)
	Insecure    bool   `yaml:"insecure"`    // the PCF's certificate is not checked (lab only)
	CA          string `yaml:"ca"`          // the CA the PCF's certificate must chain to: the core's (5g-control-plane-ca)
	DNN         string `yaml:"dnn"`         // the apps' PDU session DNN, sent only when set (empty: found by the UE's address)
	NotifListen string `yaml:"notifListen"` // where the PCF's notifications are taken: 0.0.0.0:7778
	NotifURI    string `yaml:"notifUri"`    // what the PCF is told: http://192.0.2.10:7778/mcx-n5
	VoiceKbps   int    `yaml:"voiceKbps"`   // a member's guaranteed voice + floor bit rate: 100 (the default)
	SigKbps     int    `yaml:"sigKbps"`     // an app's signalling bit rate: 50 (the default)
	VideoKbps   int    `yaml:"videoKbps"`   // a member's guaranteed MCVideo bit rate: 1500 (the default)
}

// IdMSClient is one OAuth client: the app's client_id and its only redirect URI (compared byte for byte).
type IdMSClient struct {
	ClientID    string `yaml:"clientId"`    // tossi-mcx-android
	RedirectURI string `yaml:"redirectUri"` // org.tossi.mcx:/oauth2redirect
}

// TLSFiles is the certificate and key the IdMS's HTTPS uses: its own, else the client access's.
func (i IdMS) TLSFiles(ca *ClientAccess) (cert, key string) {
	if i.CertFile != "" || ca == nil {
		return i.CertFile, i.KeyFile
	}
	return ca.CertFile, ca.KeyFile
}

// Media is where calls' media and floor control come in: each member of a call takes 4 ports of the range.
type Media struct {
	// Bind is the address the media sockets use. 0.0.0.0 (or ::) means configuration.address, the address every SDP
	// answer gives the phones: a phone takes media and floor control only from the address it sends to, and a socket
	// bound to "any" answers from whichever interface the route to the phone leaves by. Set an explicit local IP only
	// when the advertised address is not this host's (a NAT in front).
	Bind    string `yaml:"bind"`
	PortMin int    `yaml:"portMin"` // 40000
	PortMax int    `yaml:"portMax"` // 40999: 250 members at once
}

// MediaBind is the address the media relay binds to: media.bind, or configuration.address when media.bind is
// unspecified (0.0.0.0, ::). Seen live 2026-11-12: bound to 0.0.0.0 on a two-NIC server, every Floor Granted left from
// the N6 address instead of the advertised one, the phone's connected socket refused it
// (ICMP port unreachable), and push-to-talk never got the floor.
func (c *Configuration) MediaBind() netip.Addr {
	bind, err := netip.ParseAddr(c.Media.Bind)
	if err == nil && !bind.IsUnspecified() {
		return bind
	}
	if adv, err := netip.ParseAddr(c.Address); err == nil && !adv.IsUnspecified() {
		return adv
	}
	return bind // Load has refused a configuration where neither parses
}

// Group is one MC group and its members' identities (their IMPUs: sip:001010100007487@<domain>).
type Group struct {
	ID      string   `yaml:"id"`
	Name    string   `yaml:"name"`
	Members []string `yaml:"members"`
}

// DirectoryGroups is the groups as the directory takes them.
func (c Configuration) DirectoryGroups() []directory.Group {
	gs := make([]directory.Group, len(c.Groups))
	for i, g := range c.Groups {
		gs[i] = directory.Group{ID: g.ID, Name: g.Name, Members: g.Members}
	}
	return gs
}

// Sip is where the server listens for the SIP core (the S-CSCF sends it the MC requests).
type Sip struct {
	Transport string `yaml:"transport"` // udp or tcp
	Bind      string `yaml:"bind"`      // address to listen on: 0.0.0.0
	Port      int    `yaml:"port"`      // 5070 (5060 is the IMS's own)
	// Trusted are the SIP core's addresses (the S-CSCF), IPs or CIDRs: only their requests are taken.
	// Left out, any address is believed — for tests without an IMS.
	Trusted []string `yaml:"trusted"`
}

// TrustedPrefixes is Trusted read: a single IP becomes a /32 (or /128).
func (s Sip) TrustedPrefixes() ([]netip.Prefix, error) {
	ps := make([]netip.Prefix, 0, len(s.Trusted))
	var errs []error
	for _, t := range s.Trusted {
		if ip, err := netip.ParseAddr(t); err == nil {
			ps = append(ps, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(t)
		if err != nil {
			errs = append(errs, fmt.Errorf("configuration.sip.trusted %q: an IP address or a CIDR (192.168.1.0/24)", t))
			continue
		}
		ps = append(ps, p.Masked())
	}
	return ps, errors.Join(errs...)
}

// Psi is the user part of each service's PSI.
type Psi struct {
	Mcptt   string `yaml:"mcptt"`
	Mcdata  string `yaml:"mcdata"`
	Mcvideo string `yaml:"mcvideo"`
}

// Logger is the log level: debug, info, warn, error.
type Logger struct {
	Level string `yaml:"level"`
}

// Load reads and checks the configuration file at path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("configuration %s not read: %w", path, err)
	}
	c := &Config{}
	if err := yaml.Unmarshal(raw, c); err != nil {
		return nil, fmt.Errorf("configuration %s is not valid YAML: %w", path, err)
	}
	c.setDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("configuration %s: %w", path, err)
	}
	return c, nil
}

func (c *Config) setDefaults() {
	s := &c.Configuration.Sip
	if s.Transport == "" {
		s.Transport = "udp"
	}
	if s.Bind == "" {
		s.Bind = "0.0.0.0"
	}
	if s.Port == 0 {
		s.Port = 5070
	}
	p := &c.Configuration.Psi
	if p.Mcptt == "" {
		p.Mcptt = "mcptt"
	}
	if p.Mcdata == "" {
		p.Mcdata = "mcdata"
	}
	if p.Mcvideo == "" {
		p.Mcvideo = "mcvideo"
	}
	m := &c.Configuration.Media
	if m.Bind == "" {
		m.Bind = "0.0.0.0"
	}
	if m.PortMin == 0 && m.PortMax == 0 {
		m.PortMin, m.PortMax = 40000, 40999
	}
	if c.Logger.Level == "" {
		c.Logger.Level = "info"
	}
	if ca := c.Configuration.ClientAccess; ca != nil {
		if ca.Bind == "" {
			ca.Bind = "0.0.0.0"
		}
		if ca.Port == 0 {
			ca.Port = 5071
		}
	}
	if i := c.Configuration.IdMS; i != nil {
		if i.Listen == "" {
			i.Listen = "0.0.0.0:8443"
		}
		if i.Audience == "" {
			i.Audience = "tossi-mcx"
		}
		if i.TokenLifetime == 0 {
			i.TokenLifetime = time.Hour
		}
	}
}

// Validate says every problem in the configuration at once.
func (c *Config) Validate() error {
	var errs []error
	cf := c.Configuration
	if cf.Domain == "" || strings.ContainsAny(cf.Domain, " @:/") {
		errs = append(errs, fmt.Errorf("configuration.domain %q: a domain name is needed (ims.mnc001.mcc001.3gppnetwork.org)", cf.Domain))
	}
	if cf.Sip.Transport != "udp" && cf.Sip.Transport != "tcp" {
		errs = append(errs, fmt.Errorf("configuration.sip.transport %q: udp or tcp", cf.Sip.Transport))
	}
	if cf.Sip.Port < 1 || cf.Sip.Port > 65535 {
		errs = append(errs, fmt.Errorf("configuration.sip.port %d: 1 to 65535", cf.Sip.Port))
	}
	if _, err := cf.Sip.TrustedPrefixes(); err != nil {
		errs = append(errs, err)
	}
	if ip, err := netip.ParseAddr(cf.Address); err != nil || ip.IsUnspecified() {
		errs = append(errs, fmt.Errorf("configuration.address %q: the IP address the IMS and the phones reach this server at", cf.Address))
	}
	if _, err := netip.ParseAddr(cf.Media.Bind); err != nil {
		errs = append(errs, fmt.Errorf("configuration.media.bind %q: an IP address (0.0.0.0 for all)", cf.Media.Bind))
	}
	if cf.Media.PortMin < 1024 || cf.Media.PortMax > 65535 || cf.Media.PortMax-cf.Media.PortMin < 3 {
		errs = append(errs, fmt.Errorf("configuration.media ports %d-%d: at least 4 ports between 1024 and 65535",
			cf.Media.PortMin, cf.Media.PortMax))
	}
	if _, err := directory.NewGroups(cf.DirectoryGroups()); err != nil {
		errs = append(errs, fmt.Errorf("configuration.groups: %w", err))
	}
	errs = append(errs, cf.validateClientAccess()...)
	return errors.Join(errs...)
}

// validateClientAccess checks the clientAccess and idms sections: both absent is fine (the IMS edge alone).
func (cf Configuration) validateClientAccess() []error {
	var errs []error
	if n := cf.N5; n != nil {
		if u, err := url.Parse(n.PCF); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, fmt.Errorf("configuration.n5.pcf %q: the PCF's apiRoot (https://host:port)", n.PCF))
		}
		if _, _, err := net.SplitHostPort(n.NotifListen); err != nil {
			errs = append(errs, fmt.Errorf("configuration.n5.notifListen %q: host:port", n.NotifListen))
		}
		if u, err := url.Parse(n.NotifURI); err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("configuration.n5.notifUri %q: the URL the PCF sends its notifications to", n.NotifURI))
		}
		if cf.ClientAccess == nil {
			errs = append(errs, errors.New("configuration.n5 needs clientAccess: it serves the apps there"))
		}
	}
	if d := cf.MCData; d != nil {
		if cf.ClientAccess == nil || cf.IdMS == nil {
			errs = append(errs, errors.New("configuration.mcdata needs clientAccess and idms: it serves the apps there"))
		}
		if d.MaxSDSBytes < 0 || d.MaxSDSBytes > 65534 || d.QueuePerUser < 0 || d.MessageTTL < 0 || d.MaxFileBytes < 0 ||
			d.FilesQuota < 0 || d.FileTTL < 0 {
			errs = append(errs, errors.New("configuration.mcdata: sizes and times must not be negative (maxSdsBytes at most 65534)"))
		}
		if d.FilesDir != "" && !filepath.IsAbs(d.FilesDir) {
			errs = append(errs, fmt.Errorf("configuration.mcdata.filesDir %q: an absolute path", d.FilesDir))
		}
		if d.MaxFileBytes > 0 && d.FilesQuota > 0 && d.MaxFileBytes > d.FilesQuota {
			errs = append(errs, errors.New("configuration.mcdata: maxFileBytes is larger than filesQuota"))
		}
	}
	ca, im := cf.ClientAccess, cf.IdMS
	if ca != nil {
		if _, err := netip.ParseAddr(ca.Bind); err != nil {
			errs = append(errs, fmt.Errorf("configuration.clientAccess.bind %q: an IP address (0.0.0.0 for all)", ca.Bind))
		}
		if ca.Port < 1 || ca.Port > 65535 {
			errs = append(errs, fmt.Errorf("configuration.clientAccess.port %d: 1 to 65535", ca.Port))
		}
		if ca.TCPMSS != 0 && (ca.TCPMSS < netx.MinMSS || ca.TCPMSS > netx.MaxMSS) {
			errs = append(errs, fmt.Errorf("configuration.clientAccess.tcpMss %d: %d to %d (0 for the default %d)",
				ca.TCPMSS, netx.MinMSS, netx.MaxMSS, netx.DefaultMSS))
		}
		if cf.Sip.Transport == "tcp" && ca.Port == cf.Sip.Port {
			errs = append(errs, fmt.Errorf("configuration.clientAccess.port %d: the IMS edge's TCP port already", ca.Port))
		}
		errs = append(errs, needFile("configuration.clientAccess.certFile", ca.CertFile))
		errs = append(errs, needFile("configuration.clientAccess.keyFile", ca.KeyFile))
		if ca.FlowTimer < 0 || (ca.FlowTimer > 0 && (ca.FlowTimer < 10*time.Second || ca.FlowTimer > 30*time.Minute)) {
			errs = append(errs, fmt.Errorf("configuration.clientAccess.flowTimer %v: 10s to 30m (0 for the default)", ca.FlowTimer))
		}
		if ca.MaxBindings < 0 {
			errs = append(errs, fmt.Errorf("configuration.clientAccess.maxBindings %d: 0 (the default) or more", ca.MaxBindings))
		}
		if im == nil {
			errs = append(errs, errors.New("configuration.clientAccess needs configuration.idms: its tokens authorise every REGISTER and INVITE"))
		}
	}
	if im == nil {
		return errs
	}
	host, port, err := net.SplitHostPort(im.Listen)
	if ip, perr := netip.ParseAddr(host); err != nil || perr != nil || ip.IsMulticast() {
		errs = append(errs, fmt.Errorf("configuration.idms.listen %q: <ip>:<port> (0.0.0.0:8443)", im.Listen))
	} else if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		errs = append(errs, fmt.Errorf("configuration.idms.listen %q: port 1 to 65535", im.Listen))
	} else if ca != nil && p == ca.Port {
		errs = append(errs, fmt.Errorf("configuration.idms.listen %q: the client access's port already", im.Listen))
	} else if cf.Sip.Transport == "tcp" && p == cf.Sip.Port {
		errs = append(errs, fmt.Errorf("configuration.idms.listen %q: the IMS edge's TCP port already", im.Listen))
	}
	if err := checkIssuer(im.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("configuration.idms.issuer %q: %w", im.Issuer, err))
	}
	if im.Audience == "" || strings.ContainsAny(im.Audience, " \t\r\n\"") {
		errs = append(errs, fmt.Errorf("configuration.idms.audience %q: one word (tossi-mcx)", im.Audience))
	}
	if strings.ContainsAny(im.KeyID, " \t\r\n\"") {
		errs = append(errs, fmt.Errorf("configuration.idms.keyId %q: no spaces or quotes", im.KeyID))
	}
	errs = append(errs, needFile("configuration.idms.signingKeyFile", im.SigningKeyFile))
	errs = append(errs, needFile("configuration.idms.usersFile", im.UsersFile))
	if im.RefreshLifetime != 0 && (im.RefreshLifetime < time.Hour || im.RefreshLifetime > 365*24*time.Hour) {
		errs = append(errs, fmt.Errorf("configuration.idms.refreshLifetime %v: 1h to 8760h (0 for 30 days)", im.RefreshLifetime))
	}
	if im.RefreshMaxLifetime != 0 && (im.RefreshMaxLifetime < max(im.RefreshLifetime, time.Hour) || im.RefreshMaxLifetime > 365*24*time.Hour) {
		errs = append(errs, fmt.Errorf("configuration.idms.refreshMaxLifetime %v: at least refreshLifetime, at most 8760h (0 for 90 days)", im.RefreshMaxLifetime))
	}
	if im.TokenLifetime < time.Minute || im.TokenLifetime > 12*time.Hour {
		errs = append(errs, fmt.Errorf("configuration.idms.tokenLifetime %v: 1m to 12h", im.TokenLifetime))
	}
	if (im.CertFile == "") != (im.KeyFile == "") {
		errs = append(errs, errors.New("configuration.idms: certFile and keyFile go together"))
	} else if im.CertFile != "" {
		errs = append(errs, needFile("configuration.idms.certFile", im.CertFile))
		errs = append(errs, needFile("configuration.idms.keyFile", im.KeyFile))
	} else if ca == nil {
		errs = append(errs, errors.New("configuration.idms: certFile and keyFile are needed (or a clientAccess section to take them from)"))
	}
	if len(im.Clients) == 0 {
		errs = append(errs, errors.New("configuration.idms.clients: at least one (clientId tossi-mcx-android, redirectUri org.tossi.mcx:/oauth2redirect)"))
	}
	seen := map[string]bool{}
	for n, c := range im.Clients {
		where := fmt.Sprintf("configuration.idms.clients[%d]", n)
		switch {
		case c.ClientID == "" || strings.ContainsAny(c.ClientID, " \t\r\n\""):
			errs = append(errs, fmt.Errorf("%s.clientId %q: one word", where, c.ClientID))
		case c.ClientID == im.Audience:
			errs = append(errs, fmt.Errorf("%s.clientId %q: the same as the token audience", where, c.ClientID))
		case seen[c.ClientID]:
			errs = append(errs, fmt.Errorf("%s.clientId %q: given twice", where, c.ClientID))
		}
		seen[c.ClientID] = true
		if u, err := url.Parse(c.RedirectURI); err != nil || u.Scheme == "" || u.Fragment != "" ||
			strings.ContainsAny(c.RedirectURI, " #\r\n") {
			errs = append(errs, fmt.Errorf("%s.redirectUri %q: an absolute URI without a fragment (org.tossi.mcx:/oauth2redirect)", where, c.RedirectURI))
		}
	}
	return errs
}

// checkIssuer: an https URL with a host, no user, query or fragment, not ending in "/" (the IdMS's own rule).
func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "":
		return errors.New("an https URL (https://192.0.2.10:8443/idms)")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "":
		return errors.New("no user, query or fragment")
	case strings.HasSuffix(u.Path, "/"):
		return errors.New("must not end in /")
	}
	return nil
}

// needFile is nil when path names a regular file; its error never quotes the file's content.
func needFile(field, path string) error {
	if path == "" {
		return fmt.Errorf("%s: a file is needed", field)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s %q: %w", field, path, errors.Unwrap(err))
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s %q: not a regular file", field, path)
	}
	return nil
}
