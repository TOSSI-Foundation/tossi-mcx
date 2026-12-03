// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package n5

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePCF records the app sessions and answers like the TossiCore PCF (Location with its Kubernetes name).
type fakePCF struct {
	mu      sync.Mutex
	created []map[string]any
	deleted []string
}

func (p *fakePCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/npcf-policyauthorization/v1/app-sessions":
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		p.created = append(p.created, body)
		w.Header().Set("Location", "https://pcf:29507/npcf-policyauthorization/v1/app-sessions/s"+string(rune('0'+len(p.created))))
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/delete"):
		p.deleted = append(p.deleted, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (p *fakePCF) counts() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.created), len(p.deleted)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("%s: not in time", what)
}

var (
	ue  = netip.MustParseAddr("172.250.0.15")
	srv = netip.MustParseAddr("192.168.1.111")
)

// Live 2026-11-12: the phones' PDU sessions were on DNN "ims" and the AF asked for "internet": refused every time.
// Without a DNN configured none is sent (the UE's address names its session); a configured DNN that does not match
// is retried once by the address alone.
func TestTheUEsSessionIsFoundWhateverItsDNN(t *testing.T) {
	var mu sync.Mutex
	var dnns []any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npcf-policyauthorization/v1/app-sessions" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var body map[string]map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		dnn, sent := body["ascReqData"]["dnn"]
		mu.Lock()
		dnns = append(dnns, dnn)
		mu.Unlock()
		if sent && dnn != "ims" { // the session is on ims, as the PCF's SessionBinding sees it
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"status":500,"detail":"Session Binding failed[can't find Ue with Ipv4[172.250.0.15]]"}`))
			return
		}
		w.Header().Set("Location", "https://pcf:29507/npcf-policyauthorization/v1/app-sessions/s1")
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()
	for _, tc := range []struct {
		dnn  string
		want []any
	}{
		{"", []any{nil}},                     // nothing configured: the address alone, at once
		{"internet", []any{"internet", nil}}, // configured but not the session's: retried by the address
		{"ims", []any{"ims"}},                // configured and right
	} {
		mu.Lock()
		dnns = nil
		mu.Unlock()
		af, err := New(Config{PCF: ts.URL, NotifURI: "http://192.168.1.111:7778/n5", DNN: tc.dnn})
		if err != nil {
			t.Fatal(err)
		}
		af.Post(Event{Key: "d1", User: "sip:001010100007488@ims.example", Up: true, UE: ue, UERtp: 40000, UEFloor: 40002,
			Server: srv, ServerRtp: 41000, ServerFloor: 41002})
		eventually(t, "granted with dnn "+tc.dnn, func() bool { return af.Open() == 1 })
		af.Close()
		mu.Lock()
		got := fmt.Sprint(dnns)
		mu.Unlock()
		if got != fmt.Sprint(tc.want) {
			t.Errorf("dnn %q: the AF sent %s, want %s", tc.dnn, got, fmt.Sprint(tc.want))
		}
	}
}

// A member's voice: one AUDIO component (RTP, RTCP, floor control) with the guaranteed rate, the MCPTT ID named,
// the UE's address for the PCF to find its PDU session; the delete goes to the rebased Location.
func TestAMembersVoiceAsksForMissionCriticalQoS(t *testing.T) {
	pcf := &fakePCF{}
	ts := httptest.NewServer(pcf)
	defer ts.Close()
	af, err := New(Config{PCF: ts.URL, NotifURI: "http://192.168.1.111:7778/n5", DNN: "internet"})
	if err != nil {
		t.Fatal(err)
	}
	af.Post(Event{Key: "client:a:1", Up: true, User: "sip:001010100007488@ims.example", UE: ue, Server: srv,
		UERtp: 51000, UEFloor: 51002, ServerRtp: 40004, ServerFloor: 40006})
	eventually(t, "the app session", func() bool { n, _ := pcf.counts(); return n == 1 && af.Open() == 1 })

	asc := pcf.created[0]["ascReqData"].(map[string]any)
	if asc["mcpttId"] != "sip:001010100007488@ims.example" || asc["ueIpv4"] != "172.250.0.15" || asc["dnn"] != "internet" ||
		asc["afAppId"] != MCPTTAppID || asc["notifUri"] == "" {
		t.Fatalf("ascReqData %v", asc)
	}
	comp := asc["medComponents"].(map[string]any)["1"].(map[string]any)
	if comp["medType"] != "AUDIO" || comp["mirBwDl"] != "100 Kbps" || comp["marBwUl"] != "100 Kbps" {
		t.Fatalf("voice component %v", comp)
	}
	subs := comp["medSubComps"].(map[string]any)
	floor := subs["3"].(map[string]any)["fDescs"].([]any)
	if len(subs) != 3 || floor[0] != "permit out 17 from 192.168.1.111 40006 to 172.250.0.15 51002" {
		t.Fatalf("sub components %v", subs)
	}

	af.Post(Event{Key: "client:a:1", Up: false})
	eventually(t, "the delete", func() bool { _, d := pcf.counts(); return d == 1 && af.Open() == 0 })
	if !strings.HasPrefix(pcf.deleted[0], "/npcf-policyauthorization/v1/app-sessions/s1/delete") {
		t.Fatalf("delete path %q (the Location must be rebased onto the configured PCF)", pcf.deleted[0])
	}
}

// Signalling: a CONTROL component on the TLS flow (TCP). A second "up" for the same key asks nothing more.
func TestAppSignallingAndRepeatedUps(t *testing.T) {
	pcf := &fakePCF{}
	ts := httptest.NewServer(pcf)
	defer ts.Close()
	af, _ := New(Config{PCF: ts.URL, NotifURI: "http://n5"})
	e := Event{Key: "reg:sip:1@x", Up: true, User: "sip:1@x", UE: ue, Server: srv, UEPort: 41718, ServerPort: 5071, Signalling: true}
	af.Post(e)
	af.Post(e)
	eventually(t, "one app session", func() bool { n, _ := pcf.counts(); return n == 1 && af.Open() == 1 })
	time.Sleep(50 * time.Millisecond)
	if n, _ := pcf.counts(); n != 1 {
		t.Fatalf("%d app sessions for one key", n)
	}
	comp := pcf.created[0]["ascReqData"].(map[string]any)["medComponents"].(map[string]any)["1"].(map[string]any)
	fd := comp["medSubComps"].(map[string]any)["1"].(map[string]any)["fDescs"].([]any)
	if comp["medType"] != "CONTROL" || fd[1] != "permit in 6 from 172.250.0.15 41718 to 192.168.1.111 5071" {
		t.Fatalf("signalling component %v", comp)
	}
	af.Close() // deletes what is open
	if _, d := pcf.counts(); d != 1 {
		t.Fatal("Close left an app session open")
	}
}

// A PCF that refuses or is gone leaves no app session recorded, and never blocks Post.
func TestAPCFThatRefusesIsBestEffort(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	af, _ := New(Config{PCF: ts.URL, NotifURI: "http://n5", Timeout: time.Second})
	af.Post(Event{Key: "k", Up: true, User: "sip:1@x", UE: ue, Server: srv})
	time.Sleep(100 * time.Millisecond)
	if af.Open() != 0 {
		t.Fatal("a refused request was recorded as open")
	}
	ts.Close()
	start := time.Now()
	for i := 0; i < queueLen+10; i++ { // more than the queue holds: Post must still return at once
		af.Post(Event{Key: "k", Up: true, User: "sip:1@x", UE: ue, Server: srv})
	}
	if time.Since(start) > time.Second {
		t.Fatal("Post blocked")
	}
}

// A member's MCVideo stream: a VIDEO component (the PCF gives it 5QI 67) at the video rate, the same flows.
func TestAVideoStreamIsAVideoComponent(t *testing.T) {
	pcf := &fakePCF{}
	ts := httptest.NewServer(pcf)
	defer ts.Close()
	af, err := New(Config{PCF: ts.URL, NotifURI: "http://192.168.1.111:7778/n5", DNN: "internet", VideoKbps: 2000})
	if err != nil {
		t.Fatal(err)
	}
	af.Post(Event{Key: "client:v:1", Up: true, Video: true, User: "sip:001010100007488@ims.example", UE: ue, Server: srv,
		UERtp: 51000, UEFloor: 51002, ServerRtp: 40004, ServerFloor: 40006})
	eventually(t, "the app session", func() bool { n, _ := pcf.counts(); return n == 1 })
	pcf.mu.Lock()
	comp := pcf.created[0]["ascReqData"].(map[string]any)["medComponents"].(map[string]any)["1"].(map[string]any)
	pcf.mu.Unlock()
	if comp["medType"] != "VIDEO" || comp["mirBwDl"] != "2000 Kbps" || len(comp["medSubComps"].(map[string]any)) != 3 {
		t.Fatalf("video component %v", comp)
	}
}

// The PCF is checked against the core's CA: a PCF whose certificate chains to it is reached, one that CA did not sign
// is refused (never a session with an unchecked PCF), and insecure with a CA is refused at start.
func TestThePCFIsCheckedAgainstTheCoresCA(t *testing.T) {
	pcf := &fakePCF{}
	ts := httptest.NewTLSServer(pcf)
	defer ts.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	af, err := New(Config{PCF: ts.URL, NotifURI: "http://n5", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	af.Post(Event{Key: "reg:sip:1@x", Up: true, User: "sip:1@x", UE: ue, Server: srv, UEPort: 41718, ServerPort: 5071, Signalling: true})
	eventually(t, "a session with the checked PCF", func() bool { n, _ := pcf.counts(); return n == 1 && af.Open() == 1 })

	// another CA (httptest gives every test server the same certificate, so the other side is the CA here)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	otherCA := filepath.Join(t.TempDir(), "other-ca.crt")
	if err := os.WriteFile(otherCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	af2, err := New(Config{PCF: ts.URL, NotifURI: "http://n5", CAFile: otherCA})
	if err != nil {
		t.Fatal(err)
	}
	defer af2.Close()
	af2.Post(Event{Key: "reg:sip:2@x", Up: true, User: "sip:2@x", UE: ue, Server: srv, UEPort: 41719, ServerPort: 5071, Signalling: true})
	time.Sleep(300 * time.Millisecond)
	if af2.Open() != 0 {
		t.Fatal("a session with a PCF whose certificate the CA did not sign")
	}

	if _, err := New(Config{PCF: ts.URL, NotifURI: "http://n5", CAFile: ca, Insecure: true}); err == nil {
		t.Fatal("insecure together with a CA was accepted")
	}
}
