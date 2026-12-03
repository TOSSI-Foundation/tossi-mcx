// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

// tokens is a test's IdMS: token -> claims.
type tokens map[string]idms.Claims

func (t tokens) Verify(tok string) (idms.Claims, error) {
	c, ok := t[tok]
	if !ok {
		return idms.Claims{}, errors.New("unknown token")
	}
	return c, nil
}

var testTokens = tokens{
	"alice":  {MCPTTID: alice, Scope: "3gpp:mcptt:ptt_server 3gpp:mc:data_service"},
	"bob":    {MCPTTID: bob, Scope: "3gpp:mcptt:ptt_server 3gpp:mc:data_service"},
	"carol":  {MCPTTID: carol, Scope: "3gpp:mcptt:ptt_server 3gpp:mc:data_service"},
	"pttbob": {MCPTTID: bob, Scope: "3gpp:mcptt:ptt_server"},
}

type fileEnv struct {
	files *Files
	srv   *httptest.Server
	dir   string
}

func newFileEnv(t *testing.T, cfg FilesConfig) *fileEnv {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil) // its listener is open: the URL is known before it serves
	if cfg.Dir == "" {
		cfg.Dir = filepath.Join(t.TempDir(), "files")
	}
	cfg.PublicURL = "https://" + srv.Listener.Addr().String()
	f, err := OpenFiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = f.Handler(testTokens)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &fileEnv{files: f, srv: srv, dir: cfg.Dir}
}

func (e *fileEnv) do(t *testing.T, method, url, token string, body []byte, h ...string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(h); i += 2 {
		req.Header.Set(h[i], h[i+1])
	}
	res, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func (e *fileEnv) upload(t *testing.T, token string, body []byte) string {
	t.Helper()
	res := e.do(t, "POST", e.srv.URL+FilesPath, token, body, "Content-Type", "image/jpeg", "X-File-Name", "..%2F..%2Fetc%2Fscene%20photo.jpg")
	if res.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("upload: %d %s", res.StatusCode, b)
	}
	var out struct {
		URL  string `json:"url"`
		Size int64  `json:"size"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.Size != int64(len(body)) {
		t.Fatalf("upload answer %+v %v", out, err)
	}
	return out.URL
}

func TestOnlyTheOwnerAndTheRecipientsDownload(t *testing.T) {
	e := newFileEnv(t, FilesConfig{})
	photo := bytes.Repeat([]byte("jpeg"), 5000)
	url := e.upload(t, "alice", photo)
	id, err := e.files.IDOf(url)
	if err != nil {
		t.Fatal(err)
	}
	get := func(token string) *http.Response { return e.do(t, "GET", url, token, nil) }
	if res := get("alice"); res.StatusCode != 200 {
		t.Fatalf("owner: %d", res.StatusCode)
	}
	if res := get("bob"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("bob before the message: %d (want 404: not even that it exists)", res.StatusCode)
	}
	if err := e.files.Grant(id, []string{bob}); err != nil {
		t.Fatal(err)
	}
	res := get("bob")
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !bytes.Equal(b, photo) || res.Header.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("bob after: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if cd := res.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") || !strings.Contains(cd, "scene photo.jpg") || strings.Contains(cd, "..") {
		t.Fatalf("Content-Disposition %q: want an attachment named without its path", cd)
	}
	if res := get("carol"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("carol: %d", res.StatusCode)
	}
	if res := get("pttbob"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("a token without the data scope: %d", res.StatusCode)
	}
	if res := get(""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", res.StatusCode)
	}
	// a broken download goes on where it stopped
	res = e.do(t, "GET", url, "bob", nil, "Range", "bytes=100-199")
	b, _ = io.ReadAll(res.Body)
	if res.StatusCode != http.StatusPartialContent || !bytes.Equal(b, photo[100:200]) {
		t.Fatalf("range: %d %d", res.StatusCode, len(b))
	}
}

func TestUploadLimits(t *testing.T) {
	e := newFileEnv(t, FilesConfig{MaxFile: 1000, Quota: 2500})
	if res := e.do(t, "POST", e.srv.URL+FilesPath, "alice", make([]byte, 1001)); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", res.StatusCode)
	}
	if res := e.do(t, "POST", e.srv.URL+FilesPath, "alice", nil); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty: %d", res.StatusCode)
	}
	e.upload(t, "alice", make([]byte, 1000))
	e.upload(t, "alice", make([]byte, 1000))
	if res := e.do(t, "POST", e.srv.URL+FilesPath, "alice", make([]byte, 1000)); res.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("over the quota: %d", res.StatusCode)
	}
	ents, _ := os.ReadDir(e.dir)
	if len(ents) != 3 { // two files and the index: no half uploads left behind
		t.Fatalf("%d entries in the directory", len(ents))
	}
}

func TestFilesSurviveARestartAndExpire(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	e := newFileEnv(t, FilesConfig{Dir: dir, TTL: time.Hour})
	url := e.upload(t, "alice", []byte("report"))
	id, _ := e.files.IDOf(url)
	_ = e.files.Grant(id, []string{bob})
	_ = os.WriteFile(filepath.Join(dir, "upload-123"), []byte("cut"), 0o600) // an upload a restart cut

	again, err := OpenFiles(FilesConfig{Dir: dir, PublicURL: e.srv.URL, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if owner, ok := again.Owner(id); !ok || owner != alice {
		t.Fatalf("after a restart: %q %v", owner, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, "upload-123")); !os.IsNotExist(err) {
		t.Fatal("a stray upload was kept")
	}
	again.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	again.Sweep()
	if _, ok := again.Owner(id); ok {
		t.Fatal("an expired file is kept")
	}
	if _, err := os.Stat(filepath.Join(dir, id)); !os.IsNotExist(err) {
		t.Fatal("an expired file is still on disk")
	}
}

func TestAFileMessageSharesTheFileWithItsRecipients(t *testing.T) {
	e := newFileEnv(t, FilesConfig{})
	url := e.upload(t, "alice", []byte("map"))
	c := newCourier(bob)
	s := newTestService(t, c, &clock{t: time.Unix(1000, 0)}, e.files)
	if r := s.Submit(fdRequest(carol, bob, url)); r.Code != http.StatusForbidden {
		t.Fatalf("someone else's file: %+v", r)
	}
	if r := s.Submit(fdRequest(alice, bob, "https://elsewhere.example/mcdata/files/0123456789abcdef0123456789abcdef")); r.Code != http.StatusForbidden {
		t.Fatalf("a file of another server: %+v", r)
	}
	if r := s.Submit(fdRequest(alice, bob, url)); r.Code != 200 {
		t.Fatalf("%+v", r)
	}
	if it := c.next(t); it.Kind != KindFD || it.Bodies.Payload != nil {
		t.Fatalf("%+v", it)
	}
	if res := e.do(t, "GET", url, "bob", nil); res.StatusCode != 200 {
		t.Fatalf("bob after the message: %d", res.StatusCode)
	}
}

func TestFileNames(t *testing.T) {
	for in, want := range map[string]string{
		"photo.jpg": "photo.jpg", "..%2F..%2Fetc%2Fpasswd": "passwd", "a%5Cb.txt": "b.txt", "": "file",
		"%00%0d%0a": "file", "..": "file", "quote%22d.pdf": "quoted.pdf", "%E0%A4%A8%E0%A4%95%E0%A5%8D%E0%A4%B6%E0%A4%BE.png": "नक्शा.png",
	} {
		if got := fileName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
