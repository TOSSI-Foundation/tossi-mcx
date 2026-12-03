// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package clientedge

import (
	"io"
	"mime"
	"mime/multipart"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/mcdata"
)

const dataURI = "sip:mcdata@" + domain

func mcdataMessage(c *client, token, callID string, info mcdata.Info, targets []string, sig, payload []byte) response {
	parts := []bodyPart{{mcdata.InfoContentType, info.Marshal()}}
	if targets != nil {
		parts = append(parts, bodyPart{mcdata.ResourceListsContentType, mcdata.MarshalTargets(targets...)})
	}
	parts = append(parts, bodyPart{mcdata.SignallingContentType, sig})
	if payload != nil {
		parts = append(parts, bodyPart{mcdata.PayloadContentType, payload})
	}
	body, ct := multipartBody(parts)
	return c.request("MESSAGE", dataURI, callID, []string{"Authorization: Bearer " + token}, ct, string(body))
}

// partsOf reads the multipart body of a request the edge sent.
func partsOf(t *testing.T, in incoming) map[string][]byte {
	t.Helper()
	mt, params, err := mime.ParseMediaType(in.headers["content-type"])
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("Content-Type %q", in.headers["content-type"])
	}
	r := multipart.NewReader(strings.NewReader(in.body), params["boundary"])
	out := map[string][]byte{}
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		out[p.Header.Get("Content-Type")] = b
	}
}

// A group short message over the wire: the edge takes alice's MESSAGE, sends it to bob over bob's own flow with
// the server's <mcdatainfo> (alice as the sender, the group), and relays bob's delivery notification to alice.
func TestAGroupShortMessageOverTheWire(t *testing.T) {
	e := withData(t)
	a := registered(t, e, "alice")
	b := registered(t, e, "bob")

	id := mcdata.NewID()
	sig := (&mcdata.Signalling{Type: mcdata.TypeSDSSignalling, Time: uint64(time.Now().Unix()), Conversation: id, Message: id,
		Disposition: mcdata.WantDelivery}).Marshal()
	payload := (&mcdata.DataPayload{Payloads: []mcdata.Payload{{Type: mcdata.ContentText, Data: []byte("on scene")}}}).Marshal()
	res := mcdataMessage(a, "alice", "sds-1", mcdata.Info{RequestType: mcdata.GroupSDS, RequestURI: fireTeam}, nil, sig, payload)
	if res.status != 200 {
		t.Fatalf("alice's MESSAGE: %d", res.status)
	}

	in := b.readRequest("MESSAGE")
	if !strings.Contains(in.headers["from"], "sip:mcdata@") || !strings.Contains(in.headers["accept-contact"], "mcdata.sds") {
		t.Fatalf("From %q, Accept-Contact %q", in.headers["from"], in.headers["accept-contact"])
	}
	got := partsOf(t, in)
	info, err := mcdata.ParseInfo(got[mcdata.InfoContentType])
	if err != nil || info.CallingUser != alice || info.CallingGroup != fireTeam || info.RequestURI != bob {
		t.Fatalf("info %+v %v", info, err)
	}
	if string(got[mcdata.SignallingContentType]) != string(sig) || string(got[mcdata.PayloadContentType]) != string(payload) {
		t.Fatal("the bodies were changed on the way")
	}
	b.reply(in, 200, "", "")

	note := (&mcdata.Notification{Type: mcdata.TypeSDSNotification, Disposition: mcdata.Delivered, Conversation: id, Message: id}).Marshal()
	if res := mcdataMessage(b, "bob", "note-1", mcdata.Info{RequestType: mcdata.OneToOneSDS}, []string{alice}, note, nil); res.status != 200 {
		t.Fatalf("bob's notification: %d", res.status)
	}
	in = a.readRequest("MESSAGE")
	got = partsOf(t, in)
	if n, err := mcdata.ParseNotification(got[mcdata.SignallingContentType]); err != nil || n.Disposition != mcdata.Delivered || n.Message != id {
		t.Fatalf("notification %+v %v", n, err)
	}
	if info, _ := mcdata.ParseInfo(got[mcdata.InfoContentType]); info.CallingUser != bob {
		t.Fatalf("notification from %q", info.CallingUser)
	}
	a.reply(in, 200, "", "")
}

func TestShortMessagesNeedTheDataScopeAndTheService(t *testing.T) {
	e := withData(t)
	a := registered(t, e, "alice-ptt") // a token with the MCPTT scope only
	sig := (&mcdata.Signalling{Type: mcdata.TypeSDSSignalling, Conversation: mcdata.NewID(), Message: mcdata.NewID()}).Marshal()
	payload := (&mcdata.DataPayload{Payloads: []mcdata.Payload{{Type: mcdata.ContentText, Data: []byte("x")}}}).Marshal()
	if res := mcdataMessage(a, "alice-ptt", "s-1", mcdata.Info{RequestType: mcdata.GroupSDS, RequestURI: fireTeam}, nil, sig, payload); res.status != 403 {
		t.Fatalf("without the data scope: %d", res.status)
	}

	plain, _ := realEnv(t, arbiter.DefaultConfig()) // no data service
	c := registered(t, plain, "alice")
	if res := mcdataMessage(c, "alice", "s-2", mcdata.Info{RequestType: mcdata.GroupSDS, RequestURI: fireTeam}, nil, sig, payload); res.status != 404 {
		t.Fatalf("without MCData: %d", res.status)
	}
}

// withData is realEnv's edge with MCData on, as main wires it: the service (its courier the edge itself) and tokens
// with the data scope; "alice-ptt" is alice with the MCPTT scope only.
func withData(t *testing.T) *env {
	t.Helper()
	e, _ := realEnvOpts(t, arbiter.DefaultConfig(), true, func(srv *Server, v *fakeVerifier, groups *directory.Groups) {
		known := map[string]bool{alice: true, bob: true, carol: true}
		svc := mcdata.NewService(mcdata.Config{Groups: groups, KnownUser: func(u string) bool { return known[u] }}, srv)
		t.Cleanup(svc.Close)
		srv.SetData(svc)
		v.mu.Lock()
		defer v.mu.Unlock()
		for tok, c := range v.tokens {
			c.Scope += " " + MCDataScope
			v.tokens[tok] = c
		}
		v.tokens["alice-ptt"] = Claims{MCPTTID: alice, Scope: scope, Expiry: time.Now().Add(time.Hour)}
	})
	return e
}
