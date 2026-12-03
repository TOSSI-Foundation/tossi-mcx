// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"net/http"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/tossi-mcx/internal/directory"
	"github.com/TOSSI-Foundation/tossi-mcx/logger"
)

// Directory is what the service needs to know about groups.
type Directory interface {
	Lookup(id string) (directory.Group, bool)
	IsMember(groupID, user string) bool
}

// Config is the data service's. Zero values take the defaults.
type Config struct {
	Groups      Directory
	KnownUser   func(id string) bool // an MC user with this identity exists
	Files       *Files               // nil: no file distribution
	MaxSDSBytes int                  // user data in one short data message (8 KiB); larger goes as a file
	Outbox      OutboxConfig
	RecentTTL   time.Duration // how long a message is remembered: repeats, notifications (7 days)
	MaxRecent   int           // messages remembered (100 000)
}

// Request is one MESSAGE from a signed-in user, as the edge read it.
type Request struct {
	From       string   // the signed-in user (canonical identity): never taken from the bodies
	Info       Info     // the <mcdatainfo>
	Targets    []string // a one-to-one message's resource list
	Signalling []byte
	Payload    []byte // nil: none
}

// Result is the answer to the sender's MESSAGE.
type Result struct {
	Code   int // a SIP status
	Reason string
	Queued int // recipients it was queued for
}

// Service is the MCData server's logic, apart from SIP: it checks a message, finds who it is for and queues it for
// each of them; it relays the recipients' notifications back to the sender.
type Service struct {
	cfg Config
	box *Outbox
	now func() time.Time

	mu     sync.Mutex
	recent map[recentKey]*sent
	byID   map[ID][]*sent
	order  []*sent // oldest first, for forgetting
}

type recentKey struct {
	from string
	id   ID
}

// sent is a message the service took: who sent it, who it went to, which notifications have come back.
type sent struct {
	key      recentKey
	kind     Kind
	to       map[string]bool
	notified map[string]uint16 // recipient -> dispositions relayed (bit per value): each one once
	at       time.Time
}

// NewService starts the service; c delivers its items. Close stops it.
func NewService(cfg Config, c Courier) *Service { return newService(cfg, c, time.Now, time.Second) }

func newService(cfg Config, c Courier, now func() time.Time, every time.Duration) *Service {
	if cfg.MaxSDSBytes <= 0 {
		cfg.MaxSDSBytes = 8 << 10
	}
	if cfg.MaxSDSBytes > maxPayloadData {
		cfg.MaxSDSBytes = maxPayloadData
	}
	if cfg.RecentTTL <= 0 {
		cfg.RecentTTL = 7 * 24 * time.Hour
	}
	if cfg.MaxRecent <= 0 {
		cfg.MaxRecent = 100_000
	}
	s := &Service{cfg: cfg, now: now, recent: make(map[recentKey]*sent), byID: make(map[ID][]*sent)}
	s.box = newOutbox(cfg.Outbox, c, s.dropped, now, every)
	return s
}

// Wake delivers what waits for user (they registered).
func (s *Service) Wake(user string) { s.box.Wake(user) }

// Close stops delivery.
func (s *Service) Close() { s.box.Close() }

// Submit checks and routes one message.
func (s *Service) Submit(r Request) Result {
	t, err := PeekType(r.Signalling)
	if err != nil {
		return Result{Code: http.StatusBadRequest, Reason: "No MCData signalling"}
	}
	switch t {
	case TypeSDSSignalling:
		return s.message(r, KindSDS)
	case TypeFDSignalling:
		return s.message(r, KindFD)
	case TypeSDSNotification, TypeFDNotification:
		return s.notification(r, t)
	}
	return Result{Code: http.StatusBadRequest, Reason: "Not an MCData message this server serves"}
}

func (s *Service) message(r Request, kind Kind) Result {
	sig, err := ParseSignalling(r.Signalling)
	if err != nil {
		return Result{Code: http.StatusBadRequest, Reason: "MCData signalling not read"}
	}
	switch {
	case kind == KindSDS && r.Info.RequestType != OneToOneSDS && r.Info.RequestType != GroupSDS,
		kind == KindFD && r.Info.RequestType != OneToOneFD && r.Info.RequestType != GroupFD:
		return Result{Code: http.StatusBadRequest, Reason: "Request type does not match the message"}
	}
	if sig.Sender != "" {
		if id, err := directory.ParseIdentity(sig.Sender); err != nil || id != r.From {
			return Result{Code: http.StatusForbidden, Reason: "The sender is not the signed-in user"}
		}
	}
	size := 0
	var fileID string
	switch kind {
	case KindSDS:
		dp, err := ParseDataPayload(r.Payload)
		if err != nil {
			return Result{Code: http.StatusBadRequest, Reason: "MCData payload not read"}
		}
		if size = dp.Size(); size > s.cfg.MaxSDSBytes {
			return Result{Code: http.StatusRequestEntityTooLarge, Reason: "Too large for a short message: send it as a file"}
		}
	case KindFD:
		if len(r.Payload) > 0 {
			return Result{Code: http.StatusBadRequest, Reason: "A file goes by its URL, not in the message"}
		}
		if s.cfg.Files == nil {
			return Result{Code: http.StatusNotImplemented, Reason: "No file distribution on this server"}
		}
		if sig.File == nil || sig.File.Type != ContentFileURL {
			return Result{Code: http.StatusBadRequest, Reason: "No file URL"}
		}
		if fileID, err = s.cfg.Files.IDOf(string(sig.File.Data)); err != nil {
			return Result{Code: http.StatusForbidden, Reason: "Not a file of this server"}
		}
		if owner, ok := s.cfg.Files.Owner(fileID); !ok || owner != r.From {
			return Result{Code: http.StatusForbidden, Reason: "Not a file you uploaded"}
		}
	}

	key := recentKey{r.From, sig.Message}
	s.mu.Lock()
	s.forgetLocked()
	_, repeat := s.recent[key]
	s.mu.Unlock()
	if repeat { // the client sent it again (our 200 was lost): it went already
		return Result{Code: http.StatusOK, Reason: "OK"}
	}

	var targets []string
	group := ""
	if r.Info.IsGroup() {
		g, ok := s.cfg.Groups.Lookup(r.Info.RequestURI)
		if !ok {
			return Result{Code: http.StatusNotFound, Reason: "No such group"}
		}
		if !s.cfg.Groups.IsMember(g.ID, r.From) {
			return Result{Code: http.StatusForbidden, Reason: "Not a member of the group"}
		}
		group = g.ID
		for _, m := range g.Members {
			if m != r.From {
				targets = append(targets, m)
			}
		}
	} else {
		raw := r.Info.RequestURI
		switch len(r.Targets) {
		case 0:
		case 1:
			raw = r.Targets[0]
		default:
			return Result{Code: http.StatusBadRequest, Reason: "A one-to-one message has one target"}
		}
		to, err := directory.ParseIdentity(raw)
		if err != nil {
			return Result{Code: http.StatusBadRequest, Reason: "No target"}
		}
		if to == r.From {
			return Result{Code: http.StatusBadRequest, Reason: "A message to yourself"}
		}
		if s.cfg.KnownUser == nil || !s.cfg.KnownUser(to) {
			return Result{Code: http.StatusNotFound, Reason: "No such user"}
		}
		targets = []string{to}
	}
	if kind == KindFD && len(targets) > 0 {
		if err := s.cfg.Files.Grant(fileID, targets); err != nil {
			return Result{Code: http.StatusServiceUnavailable, Reason: "File not shared"}
		}
	}

	queued := 0
	var lastErr error
	for _, to := range targets {
		it := &Item{To: to, From: r.From, Kind: kind, Conversation: sig.Conversation, Message: sig.Message, Disposition: sig.Disposition,
			Bodies: Bodies{
				Info:       Info{RequestType: r.Info.RequestType, RequestURI: to, CallingUser: r.From, CallingGroup: group},
				Signalling: r.Signalling,
				Payload:    r.Payload,
			}}
		if err := s.box.Put(it); err != nil {
			lastErr = err
			continue
		}
		queued++
	}
	if queued == 0 && len(targets) > 0 {
		reason := "The recipient has too many messages waiting"
		if lastErr == ErrNoSpace {
			reason = "The message store is full"
		}
		return Result{Code: http.StatusServiceUnavailable, Reason: reason}
	}
	s.remember(key, kind, targets)
	where := "nobody"
	switch {
	case group != "":
		where = group
	case len(targets) > 0:
		where = logger.MaskIdentity(targets[0])
	}
	logger.DataLog.Infow("Data message accepted", "kind", kind.String(), "from", logger.MaskIdentity(r.From), "to", where,
		"recipients", len(targets), "queued", queued, "octets", size)
	return Result{Code: http.StatusOK, Reason: "OK", Queued: queued}
}

// notification relays a recipient's notification (delivered, read, downloaded) to the message's sender. Only a
// recipient of the message may send one, and each kind of notification goes once.
func (s *Service) notification(r Request, t MessageType) Result {
	n, err := ParseNotification(r.Signalling)
	if err != nil {
		return Result{Code: http.StatusBadRequest, Reason: "MCData notification not read"}
	}
	if n.Sender != "" {
		if id, err := directory.ParseIdentity(n.Sender); err != nil || id != r.From {
			return Result{Code: http.StatusForbidden, Reason: "The sender is not the signed-in user"}
		}
	}
	want := KindSDS
	rt := OneToOneSDS
	if t == TypeFDNotification {
		want, rt = KindFD, OneToOneFD
	}
	s.mu.Lock()
	var rec *sent
	for _, x := range s.byID[n.Message] {
		if x.kind == want && x.to[r.From] {
			rec = x
			break
		}
	}
	dup := false
	if rec != nil {
		bit := uint16(1) << n.Disposition
		dup = rec.notified[r.From]&bit != 0
		rec.notified[r.From] |= bit
	}
	s.mu.Unlock()
	if rec == nil {
		return Result{Code: http.StatusNotFound, Reason: "No such message"}
	}
	if dup {
		return Result{Code: http.StatusOK, Reason: "OK"}
	}
	it := &Item{To: rec.key.from, From: r.From, Kind: KindNotification, Conversation: n.Conversation, Message: n.Message,
		Bodies: Bodies{Info: Info{RequestType: rt, RequestURI: rec.key.from, CallingUser: r.From}, Signalling: r.Signalling}}
	if err := s.box.Put(it); err != nil {
		return Result{Code: http.StatusServiceUnavailable, Reason: "The sender has too many messages waiting"}
	}
	return Result{Code: http.StatusOK, Reason: "OK", Queued: 1}
}

// dropped hears of an item that left undelivered: the sender of a short message that asked for a delivery
// notification is told it was not delivered (by the server, in the recipient's name).
func (s *Service) dropped(it *Item, why DropReason) {
	logger.DataLog.Infow("Data message not delivered", "kind", it.Kind.String(), "to", logger.MaskIdentity(it.To),
		"expired", why == DropExpired)
	if it.Kind != KindSDS || it.Disposition&WantDelivery == 0 {
		return // never a notice about a notice
	}
	n := &Notification{Type: TypeSDSNotification, Disposition: Undelivered, Time: uint64(s.now().Unix()),
		Conversation: it.Conversation, Message: it.Message, Sender: it.To}
	_ = s.box.Put(&Item{To: it.From, From: it.To, Kind: KindNotification, Conversation: it.Conversation, Message: it.Message,
		Bodies: Bodies{Info: Info{RequestType: OneToOneSDS, RequestURI: it.From, CallingUser: it.To}, Signalling: n.Marshal()}})
}

func (s *Service) remember(key recentKey, kind Kind, to []string) {
	rec := &sent{key: key, kind: kind, to: make(map[string]bool, len(to)), notified: make(map[string]uint16), at: s.now()}
	for _, t := range to {
		rec.to[t] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.recent[key]; ok {
		return
	}
	s.recent[key] = rec
	s.byID[key.id] = append(s.byID[key.id], rec)
	s.order = append(s.order, rec)
	s.forgetLocked()
}

// forgetLocked drops the messages remembered longer than RecentTTL, and the oldest beyond MaxRecent.
func (s *Service) forgetLocked() {
	cut := s.now().Add(-s.cfg.RecentTTL)
	n := 0
	for n < len(s.order) && (s.order[n].at.Before(cut) || len(s.order)-n > s.cfg.MaxRecent) {
		rec := s.order[n]
		delete(s.recent, rec.key)
		list := s.byID[rec.key.id]
		for i, x := range list {
			if x == rec {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(s.byID, rec.key.id)
		} else {
			s.byID[rec.key.id] = list
		}
		s.order[n] = nil
		n++
	}
	if n > 0 {
		s.order = append(s.order[:0], s.order[n:]...)
	}
}
