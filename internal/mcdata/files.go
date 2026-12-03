// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/internal/idms"
)

// TokenVerifier checks a client's access token (the IdMS's).
type TokenVerifier interface {
	Verify(token string) (idms.Claims, error)
}

// FilesConfig is the content server's. Zero values take the defaults.
type FilesConfig struct {
	Dir       string        // where the files and their index are kept (made 0700)
	PublicURL string        // https://192.0.2.10:8443: a file's URL is PublicURL + FilesPath + "/" + id
	MaxFile   int64         // one file (50 MiB)
	Quota     int64         // all files together (2 GiB)
	TTL       time.Duration // how long a file is kept (7 days)
}

// FilesPath is where the content server answers, on the IdMS's HTTPS port.
const FilesPath = "/mcdata/files"

const (
	indexName   = "index.json"
	maxReaders  = 4096
	maxNameRune = 128
)

// Files is the MCData content server for file distribution over HTTP (TS 24.282 §10.2.3): a client uploads a file,
// sends its URL in an FD message, and only the users that message went to (and the uploader) may download it.
// Files and their index survive a restart; each is deleted when it expires.
type Files struct {
	cfg FilesConfig
	now func() time.Time

	mu       sync.Mutex
	files    map[string]*fileMeta
	used     int64 // octets of the stored files
	reserved int64 // octets of uploads in progress
}

type fileMeta struct {
	ID      string    `json:"id"`
	Owner   string    `json:"owner"`
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Readers []string  `json:"readers,omitempty"`
}

func (m *fileMeta) mayRead(user string) bool {
	if user == m.Owner {
		return true
	}
	for _, r := range m.Readers {
		if r == user {
			return true
		}
	}
	return false
}

// OpenFiles opens (or creates) the content server's directory and loads its index: files missing on disk, expired
// ones and stray uploads are cleared away.
func OpenFiles(cfg FilesConfig) (*Files, error) {
	if cfg.Dir == "" {
		return nil, errors.New("mcdata files: a directory is needed")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("mcdata files: public URL %q must be https://host[:port]", cfg.PublicURL)
	}
	if cfg.MaxFile <= 0 {
		cfg.MaxFile = 50 << 20
	}
	if cfg.Quota <= 0 {
		cfg.Quota = 2 << 30
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 7 * 24 * time.Hour
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("mcdata files: %w", err)
	}
	f := &Files{cfg: cfg, now: time.Now, files: make(map[string]*fileMeta)}
	if b, err := os.ReadFile(filepath.Join(cfg.Dir, indexName)); err == nil {
		var list []*fileMeta
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("mcdata files: index not read: %w", err)
		}
		for _, m := range list {
			if !validFileID(m.ID) {
				continue
			}
			st, err := os.Stat(filepath.Join(cfg.Dir, m.ID))
			if err != nil || st.Size() != m.Size {
				continue
			}
			f.files[m.ID] = m
			f.used += m.Size
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("mcdata files: %w", err)
	}
	// anything in the directory not in the index (an upload cut by a restart) goes
	if ents, err := os.ReadDir(cfg.Dir); err == nil {
		for _, e := range ents {
			if n := e.Name(); n != indexName && f.files[n] == nil {
				_ = os.Remove(filepath.Join(cfg.Dir, n))
			}
		}
	}
	f.Sweep()
	return f, nil
}

// URL is the download address of file id.
func (f *Files) URL(id string) string { return f.cfg.PublicURL + FilesPath + "/" + id }

// IDOf is the file id in a URL of this content server; an error for any other URL.
func (f *Files) IDOf(raw string) (string, error) {
	id, ok := strings.CutPrefix(raw, f.cfg.PublicURL+FilesPath+"/")
	if !ok || !validFileID(id) {
		return "", errors.New("mcdata files: not a file of this server")
	}
	return id, nil
}

// Owner is who uploaded file id, when it is kept.
func (f *Files) Owner(id string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.files[id]
	if m == nil || f.now().After(m.Expires) {
		return "", false
	}
	return m.Owner, true
}

// Grant lets users download file id (the users an FD message went to).
func (f *Files) Grant(id string, users []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.files[id]
	if m == nil {
		return errors.New("mcdata files: no such file")
	}
	for _, u := range users {
		if !m.mayRead(u) {
			if len(m.Readers) == maxReaders {
				return errors.New("mcdata files: too many readers")
			}
			m.Readers = append(m.Readers, u)
		}
	}
	return f.saveLocked()
}

// Sweep deletes the expired files.
func (f *Files) Sweep() {
	f.mu.Lock()
	defer f.mu.Unlock()
	now, changed := f.now(), false
	for id, m := range f.files {
		if now.After(m.Expires) {
			_ = os.Remove(filepath.Join(f.cfg.Dir, id))
			delete(f.files, id)
			f.used -= m.Size
			changed = true
		}
	}
	if changed {
		_ = f.saveLocked()
	}
}

// saveLocked writes the index: whole, to a new file renamed over the old one (never half written).
func (f *Files) saveLocked() error {
	list := make([]*fileMeta, 0, len(f.files))
	for _, m := range f.files {
		list = append(list, m)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tmp := filepath.Join(f.cfg.Dir, indexName+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(f.cfg.Dir, indexName))
}

// Handler serves POST FilesPath (upload) and GET FilesPath/<id> (download), Bearer token and TLS only.
func (f *Files) Handler(v TokenVerifier) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+FilesPath, func(w http.ResponseWriter, r *http.Request) {
		if user, ok := bearer(w, r, v); ok {
			f.upload(w, r, user)
		}
	})
	mux.HandleFunc("GET "+FilesPath+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		if user, ok := bearer(w, r, v); ok {
			f.download(w, r, user, r.PathValue("id"))
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
		h.Set("Cache-Control", "no-store")
		if r.TLS == nil {
			http.Error(w, "TLS required", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func bearer(w http.ResponseWriter, r *http.Request, v TokenVerifier) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || strings.TrimSpace(tok) == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx"`)
		http.Error(w, "a Bearer access token is required", http.StatusUnauthorized)
		return "", false
	}
	c, err := v.Verify(strings.TrimSpace(tok))
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx", error="invalid_token"`)
		http.Error(w, "the access token is not valid", http.StatusUnauthorized)
		return "", false
	}
	if !c.HasScope(idms.ScopeMCData) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tossi-mcx", error="insufficient_scope"`)
		http.Error(w, "the access token is not for MCData", http.StatusForbidden)
		return "", false
	}
	user, err := directory.ParseIdentity(c.MCPTTID)
	if err != nil {
		http.Error(w, "the access token names no MC user", http.StatusForbidden)
		return "", false
	}
	return user, true
}

// transferTime is how long one upload or download may take: the HTTPS port's own deadlines are seconds, made for
// sign-ins, so a file's request sets its own (http.ResponseController).
const transferTime = 15 * time.Minute

func (f *Files) upload(w http.ResponseWriter, r *http.Request, user string) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(transferTime))
	_ = rc.SetWriteDeadline(time.Now().Add(transferTime))
	if r.ContentLength > f.cfg.MaxFile {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}
	want := f.cfg.MaxFile
	if r.ContentLength > 0 {
		want = r.ContentLength
	}
	f.mu.Lock()
	if f.used+f.reserved+want > f.cfg.Quota {
		f.mu.Unlock()
		http.Error(w, "the content server is full", http.StatusInsufficientStorage)
		return
	}
	f.reserved += want
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.reserved -= want
		f.mu.Unlock()
	}()

	tmp, err := os.CreateTemp(f.cfg.Dir, "upload-*")
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	defer func() {
		if tmp != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(http.MaxBytesReader(w, r.Body, want+1), want+1))
	if err != nil {
		http.Error(w, "upload not read", http.StatusBadRequest)
		return
	}
	if n > want || (r.ContentLength > 0 && n != r.ContentLength) {
		http.Error(w, "file too large, or not the length announced", http.StatusRequestEntityTooLarge)
		return
	}
	if n == 0 {
		http.Error(w, "empty file", http.StatusBadRequest)
		return
	}
	if err := tmp.Sync(); err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	id := newFileID()
	if err := os.Rename(tmp.Name(), filepath.Join(f.cfg.Dir, id)); err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	tmp.Close()
	tmp = nil
	now := f.now()
	m := &fileMeta{ID: id, Owner: user, Name: fileName(r.Header.Get("X-File-Name")), Type: mediaType(r.Header.Get("Content-Type")),
		Size: n, SHA256: hex.EncodeToString(sum.Sum(nil)), Created: now, Expires: now.Add(f.cfg.TTL)}
	f.mu.Lock()
	f.files[id] = m
	f.used += n
	err = f.saveLocked()
	f.mu.Unlock()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", f.URL(id))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"url": f.URL(id), "size": n, "sha256": m.SHA256, "expires": m.Expires.UTC().Format(time.RFC3339),
	})
}

func (f *Files) download(w http.ResponseWriter, r *http.Request, user, id string) {
	f.mu.Lock()
	m := f.files[id]
	ok := validFileID(id) && m != nil && !f.now().After(m.Expires) && m.mayRead(user)
	var meta fileMeta
	if ok {
		meta = *m
	}
	f.mu.Unlock()
	if !ok {
		http.Error(w, "no such file", http.StatusNotFound) // the same answer whether it exists or not
		return
	}
	file, err := os.Open(filepath.Join(f.cfg.Dir, id))
	if err != nil {
		http.Error(w, "no such file", http.StatusNotFound)
		return
	}
	defer file.Close()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferTime))
	h := w.Header()
	h.Set("Content-Type", meta.Type)
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": meta.Name}))
	h.Set("X-File-Name", url.PathEscape(meta.Name))
	h.Set("X-File-SHA256", meta.SHA256)
	h.Set("ETag", `"`+meta.SHA256[:32]+`"`)
	h.Set("X-File-Size", strconv.FormatInt(meta.Size, 10))
	http.ServeContent(w, r, "", meta.Created, file) // with Range: a broken download goes on where it stopped
}

func newFileID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("mcdata: no random source: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func validFileID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

// fileName is a display name from the client's X-File-Name (percent-encoded UTF-8): no path, no control characters.
func fileName(raw string) string {
	s, err := url.PathUnescape(raw)
	if err != nil || !utf8.ValidString(s) {
		s = ""
	}
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '"' {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxNameRune {
		s = string(r[:maxNameRune])
	}
	if s == "" || s == "." || s == ".." {
		return "file"
	}
	return s
}

func mediaType(ct string) string {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.Contains(mt, "/") {
		return "application/octet-stream"
	}
	return mt
}
