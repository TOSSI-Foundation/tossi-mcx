// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package n5 is TossiCore MCX as an application function (AF) towards the PCF (Npcf_PolicyAuthorization, TS
// 29.514): for each app member in a call it asks for mission critical QoS for the member's voice and floor control,
// and while an app is registered, for its SIP signalling. The request names the user's MCPTT ID; the PCF then gives
// 5QI 65 (mission critical push to talk voice, a guaranteed bit rate) and 5QI 69 (mission critical signalling), with
// the highest ARP, so the cell keeps them when it is full (TS 23.501 table 5.7.4-1).
//
// Everything here is best effort and never in a call's way: the session layer only drops an event in a queue, one
// worker turns the queue into PCF requests in order (a member's "down" never overtakes its "up"), and a PCF that is
// slow or refuses leaves the call running without the priority (logged).
package n5

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/logger"
)

// MCPTTAppID is the MCPTT ICSI (TS 24.379 §6.2.1), the afAppId of the AF's requests.
const MCPTTAppID = `urn:urn-7:3gpp-service.ims.icsi.mcptt`

// Config is where the PCF is and how the AF presents itself.
type Config struct {
	PCF      string // the PCF's apiRoot, e.g. https://pcf.tossi-core.svc.cluster.local:29507
	Insecure bool   // the PCF's certificate is not checked (lab only; never together with CAFile)
	// CAFile is the CA the PCF's certificate must chain to: the core's own (Kubernetes secret 5g-control-plane-ca,
	// key ca.crt). Empty: the system's roots.
	CAFile string
	// DNN, when set, names the DNN of the apps' PDU sessions in the request. Empty (the default): the UE's address
	// alone finds its PDU session, whatever APN the phone uses (live 2026-11-12: phones on APN "ims" were refused
	// every time because "internet" was sent).
	DNN       string
	NotifURI  string        // where the PCF sends its notifications (Listen below serves them)
	VoiceKbps int           // the guaranteed bit rate of a member's voice and floor control: 100
	SigKbps   int           // the bit rate of an app's SIP signalling: 50
	VideoKbps int           // the guaranteed bit rate of a member's MCVideo stream (H.264 + its control): 1500
	Timeout   time.Duration // one PCF request: 5 s
}

// Event is one change the AF acts on: a member's media (Media) or an app's signalling (Signalling) up or down.
type Event struct {
	Key  string // the dialog (media) or "reg:<user>" (signalling): what Down names
	Up   bool
	User string // the MCPTT ID

	UE, Server netip.Addr // the UE's address (its PDU session) and TossiCore MCX's
	// Media: the RTP and floor control ports (RTCP is RTP+1); Signalling: the TCP ports of the TLS flow
	UERtp, UEFloor, ServerRtp, ServerFloor int
	UEPort, ServerPort                     int
	Signalling                             bool
	Video                                  bool // the media is an MCVideo stream: a VIDEO component (5QI 67 at the PCF)
}

// AF turns events into app sessions at the PCF.
type AF struct {
	cfg    Config
	hc     *http.Client
	queue  chan Event
	mu     sync.Mutex
	open   map[string]string // event key -> the app session's URL (rebased onto cfg.PCF)
	done   chan struct{}
	closed sync.Once
}

const queueLen = 1024

// New starts the AF's worker. Close stops it (open app sessions are deleted first).
func New(cfg Config) (*AF, error) {
	if cfg.PCF == "" || cfg.NotifURI == "" {
		return nil, fmt.Errorf("n5: the PCF and the notification URI are required")
	}
	if cfg.VideoKbps <= 0 {
		cfg.VideoKbps = 1500
	}
	if cfg.VoiceKbps <= 0 {
		cfg.VoiceKbps = 100
	}
	if cfg.SigKbps <= 0 {
		cfg.SigKbps = 50
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.Insecure} // #nosec G402 -- lab PCF, opt-in
	if cfg.CAFile != "" {
		if cfg.Insecure {
			return nil, fmt.Errorf("n5: insecure and a CA exclude each other: the CA checks the PCF, insecure does not")
		}
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("n5: the PCF's CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("n5: no certificate in %s", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	a := &AF{cfg: cfg, hc: &http.Client{Timeout: cfg.Timeout, Transport: tr}, queue: make(chan Event, queueLen),
		open: map[string]string{}, done: make(chan struct{})}
	go a.run()
	return a, nil
}

// Post queues an event and never blocks: a full queue drops it (logged), as a stuck PCF must not hold a call.
func (a *AF) Post(e Event) {
	select {
	case a.queue <- e:
	default:
		logger.AppLog.Warnw("N5: event dropped, the queue is full", "user", logger.MaskIdentity(e.User), "up", e.Up)
	}
}

// Open says how many app sessions are open (the status line, tests).
func (a *AF) Open() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.open)
}

// Close stops the worker after deleting every app session it opened.
func (a *AF) Close() {
	a.closed.Do(func() {
		close(a.queue)
		<-a.done
	})
}

func (a *AF) run() {
	defer close(a.done)
	for e := range a.queue {
		if e.Up {
			a.create(e)
		} else {
			a.delete(e.Key)
		}
	}
	a.mu.Lock()
	keys := make([]string, 0, len(a.open))
	for k := range a.open {
		keys = append(keys, k)
	}
	a.mu.Unlock()
	for _, k := range keys {
		a.delete(k)
	}
}

// The request body, the shape setu's proven N5 requests have (TS 29.514 AppSessionContextReqData), with mcpttId.
type ascReqData struct {
	AfAppID       string                    `json:"afAppId"`
	DNN           string                    `json:"dnn,omitempty"`
	McpttID       string                    `json:"mcpttId"`
	MedComponents map[string]mediaComponent `json:"medComponents"`
	EvSubsc       evSubsc                   `json:"evSubsc"`
	NotifURI      string                    `json:"notifUri"`
	SponStatus    string                    `json:"sponStatus"`
	SuppFeat      string                    `json:"suppFeat"`
	UeIPv4        string                    `json:"ueIpv4,omitempty"`
	UeIPv6        string                    `json:"ueIpv6Prefix,omitempty"`
}

type mediaComponent struct {
	MedCompN    int                     `json:"medCompN"`
	MedType     string                  `json:"medType"`
	FStatus     string                  `json:"fStatus"`
	MarBwUl     string                  `json:"marBwUl"`
	MarBwDl     string                  `json:"marBwDl"`
	MirBwUl     string                  `json:"mirBwUl"`
	MirBwDl     string                  `json:"mirBwDl"`
	MedSubComps map[string]mediaSubComp `json:"medSubComps"`
}

type mediaSubComp struct {
	FNum      int      `json:"fNum"`
	FDescs    []string `json:"fDescs"`
	FStatus   string   `json:"fStatus"`
	FlowUsage string   `json:"flowUsage,omitempty"`
}

type evSubsc struct {
	Events   []event `json:"events"`
	NotifURI string  `json:"notifUri"`
}

type event struct {
	Event       string `json:"event"`
	NotifMethod string `json:"notifMethod"`
}

// flows is the two IPFilterRule flow descriptions of one flow (TS 29.514 §5.6.3.2: "permit out" is downlink, from
// the server to the UE; "permit in" uplink).
func flows(proto int, server netip.Addr, sPort int, ue netip.Addr, uPort int) []string {
	p := strconv.Itoa(proto)
	return []string{
		fmt.Sprintf("permit out %s from %s %d to %s %d", p, server, sPort, ue, uPort),
		fmt.Sprintf("permit in %s from %s %d to %s %d", p, ue, uPort, server, sPort),
	}
}

func kbps(n int) string { return strconv.Itoa(n) + " Kbps" }

// body is the app session a member's voice (RTP, RTCP, floor control: one AUDIO component, one GBR flow) or an app's
// signalling (one CONTROL component on the TLS flow) needs.
func (a *AF) body(e Event) ascReqData {
	var comp mediaComponent
	if e.Signalling {
		comp = mediaComponent{MedCompN: 1, MedType: "CONTROL", FStatus: "ENABLED",
			MarBwUl: kbps(a.cfg.SigKbps), MarBwDl: kbps(a.cfg.SigKbps), MirBwUl: kbps(a.cfg.SigKbps), MirBwDl: kbps(a.cfg.SigKbps),
			MedSubComps: map[string]mediaSubComp{"1": {FNum: 1, FStatus: "ENABLED",
				FDescs: flows(6, e.Server, e.ServerPort, e.UE, e.UEPort)}}}
	} else {
		v, typ := kbps(a.cfg.VoiceKbps), "AUDIO"
		if e.Video {
			v, typ = kbps(a.cfg.VideoKbps), "VIDEO"
		}
		comp = mediaComponent{MedCompN: 1, MedType: typ, FStatus: "ENABLED", MarBwUl: v, MarBwDl: v, MirBwUl: v, MirBwDl: v,
			MedSubComps: map[string]mediaSubComp{
				"1": {FNum: 1, FStatus: "ENABLED", FDescs: flows(17, e.Server, e.ServerRtp, e.UE, e.UERtp)},
				"2": {FNum: 2, FStatus: "ENABLED", FlowUsage: "RTCP", FDescs: flows(17, e.Server, e.ServerRtp+1, e.UE, e.UERtp+1)},
				"3": {FNum: 3, FStatus: "ENABLED", FDescs: flows(17, e.Server, e.ServerFloor, e.UE, e.UEFloor)},
			}}
	}
	d := ascReqData{
		AfAppID: MCPTTAppID, DNN: a.cfg.DNN, McpttID: e.User,
		MedComponents: map[string]mediaComponent{"1": comp},
		EvSubsc: evSubsc{NotifURI: a.cfg.NotifURI, Events: []event{
			{Event: "QOS_NOTIF", NotifMethod: "PERIODIC"}, {Event: "ANI_REPORT", NotifMethod: "ONE_TIME"},
		}},
		NotifURI: a.cfg.NotifURI, SponStatus: "SPONSOR_DISABLED", SuppFeat: "5",
	}
	if e.UE.Is4() || e.UE.Is4In6() {
		d.UeIPv4 = e.UE.Unmap().String()
	} else {
		d.UeIPv6 = netip.PrefixFrom(e.UE, 64).Masked().String()
	}
	return d
}

func (a *AF) create(e Event) {
	a.mu.Lock()
	_, have := a.open[e.Key]
	a.mu.Unlock()
	if have {
		return // already asked for (a re-INVITE in the same dialog)
	}
	what := "voice"
	switch {
	case e.Signalling:
		what = "signalling"
	case e.Video:
		what = "video"
	}
	d := a.body(e)
	status, body, location, err := a.post(d)
	if err == nil && status != http.StatusCreated && d.DNN != "" {
		// the configured DNN is not the one of the UE's PDU session (a phone on another APN): its address alone
		// still names that session
		logger.AppLog.Infow("N5: the UE's PDU session is not on the configured DNN, asking by its address alone",
			"for", what, "user", logger.MaskIdentity(e.User), "dnn", d.DNN, "status", status)
		d.DNN = ""
		status, body, location, err = a.post(d)
	}
	if err != nil {
		logger.AppLog.Warnw("N5: no mission critical QoS (PCF unreachable)", "for", what, "user", logger.MaskIdentity(e.User), "error", err)
		return
	}
	if status != http.StatusCreated {
		logger.AppLog.Warnw("N5: no mission critical QoS (PCF refused)", "for", what, "user", logger.MaskIdentity(e.User),
			"status", status, "detail", clip(body))
		return
	}
	loc := a.rebase(location)
	a.mu.Lock()
	a.open[e.Key] = loc
	a.mu.Unlock()
	logger.AppLog.Infow("N5: mission critical QoS granted", "for", what, "user", logger.MaskIdentity(e.User))
}

// post asks the PCF for an app session: its status, a short body, and the Location of the session made.
func (a *AF) post(d ascReqData) (status int, body, location string, err error) {
	b, _ := json.Marshal(map[string]any{"ascReqData": d})
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.PCF+"/npcf-policyauthorization/v1/app-sessions", bytes.NewReader(b))
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := a.hc.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return res.StatusCode, string(raw), res.Header.Get("Location"), nil
}

func (a *AF) delete(key string) {
	a.mu.Lock()
	loc, ok := a.open[key]
	delete(a.open, key)
	a.mu.Unlock()
	if !ok || loc == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loc+"/delete", nil)
	if err != nil {
		return
	}
	res, err := a.hc.Do(req)
	if err != nil {
		logger.AppLog.Warnw("N5: app session not deleted (PCF unreachable): its rules stay until the PDU session ends", "error", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode != http.StatusNotFound { // 404: gone already
		logger.AppLog.Warnw("N5: app session not deleted", "status", res.StatusCode)
	}
}

// rebase puts the app session's Location onto cfg.PCF: the PCF answers with its Kubernetes name (https://pcf:29507/...),
// which this host cannot reach; a delete sent there would fail and leave the PCC rules behind (setu found it live).
func (a *AF) rebase(loc string) string {
	if i := strings.Index(loc, "/npcf-policyauthorization"); i >= 0 {
		return strings.TrimRight(a.cfg.PCF, "/") + loc[i:]
	}
	return loc
}

func clip(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// NotifyHandler takes the PCF's notifications (QoS notification, access network info, termination): answered 204,
// logged by type only. A termination (the PDU session went) ends the app session on the PCF's side already.
func NotifyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
		logger.AppLog.Debugw("N5: PCF notification", "path", r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	})
}
