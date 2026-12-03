// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package mcdata

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Kind is what an item carries.
type Kind uint8

const (
	KindSDS Kind = iota + 1
	KindFD
	KindNotification
)

func (k Kind) String() string {
	switch k {
	case KindSDS:
		return "sds"
	case KindFD:
		return "fd"
	case KindNotification:
		return "notification"
	}
	return "unknown"
}

// Bodies are what one recipient's MESSAGE carries.
type Bodies struct {
	Info       Info
	Signalling []byte
	Payload    []byte // nil: none (a file's message, a notification)
}

// Item is one message for one user, kept until their client takes it, refuses it, or it expires.
type Item struct {
	To           string // the recipient
	From         string // the sender
	Kind         Kind
	Bodies       Bodies
	Conversation ID
	Message      ID   // the message (for a notification: the message it is about)
	Disposition  byte // what the sender asked to hear back
	Expires      time.Time
}

func (it *Item) size() int {
	return len(it.Bodies.Signalling) + len(it.Bodies.Payload) + 512 // the info body and the bookkeeping
}

// Courier sends items to clients: the client edge, over each client's own flow.
type Courier interface {
	// Reachable is whether the user has a live registration to send over.
	Reachable(user string) bool
	// Deliver sends the item and waits for the client's final answer: nil when it took it (2xx), ErrRefused when it
	// never will (a 4xx other than 408/480), anything else when it should be tried again later.
	Deliver(ctx context.Context, it *Item) error
}

// ErrRefused is a client's final no to an item.
var ErrRefused = errors.New("mcdata: the client refused the message")

var (
	ErrQueueFull = errors.New("mcdata: the recipient has too many messages waiting")
	ErrNoSpace   = errors.New("mcdata: the server's message store is full")
	errClosed    = errors.New("mcdata: the outbox is closed")
)

// DropReason is why an item left the outbox undelivered.
type DropReason uint8

const (
	DropExpired DropReason = iota + 1
	DropRefused
)

// OutboxConfig bounds the outbox. Zero values take the defaults.
type OutboxConfig struct {
	PerUser  int           // items waiting for one user (200)
	MaxBytes int           // octets of all items (64 MiB)
	TTL      time.Duration // how long an item waits for its recipient (24 h)
	Retry    time.Duration // after a failed delivery, the next try (30 s)
	Timeout  time.Duration // how long one delivery waits for the client's answer (15 s)
}

func (c OutboxConfig) withDefaults() OutboxConfig {
	if c.PerUser <= 0 {
		c.PerUser = 200
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = 64 << 20
	}
	if c.TTL <= 0 {
		c.TTL = 24 * time.Hour
	}
	if c.Retry <= 0 {
		c.Retry = 30 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Second
	}
	return c
}

// Outbox keeps each user's waiting items in order and delivers them one at a time while the user is reachable:
// store and forward. A message to someone signed out waits (up to TTL) and goes when they register again (Wake).
// In memory: a restart of the server loses what waits.
type Outbox struct {
	cfg     OutboxConfig
	courier Courier
	onDrop  func(*Item, DropReason)
	now     func() time.Time

	mu     sync.Mutex
	queues map[string]*queue
	bytes  int
	closed bool
	stop   chan struct{}
	wg     sync.WaitGroup
}

type queue struct {
	items   []*Item
	busy    bool      // a worker is delivering this queue
	retryAt time.Time // zero: deliver as soon as possible
}

// NewOutbox starts an outbox; onDrop (may be nil) hears of every item that leaves undelivered. Close stops it.
func NewOutbox(cfg OutboxConfig, c Courier, onDrop func(*Item, DropReason)) *Outbox {
	return newOutbox(cfg, c, onDrop, time.Now, time.Second)
}

// newOutbox is NewOutbox with its clock and its janitor's period (0: no janitor, the caller sweeps: tests).
func newOutbox(cfg OutboxConfig, c Courier, onDrop func(*Item, DropReason), now func() time.Time, every time.Duration) *Outbox {
	o := &Outbox{cfg: cfg.withDefaults(), courier: c, onDrop: onDrop, now: now,
		queues: make(map[string]*queue), stop: make(chan struct{})}
	if every > 0 {
		o.wg.Add(1)
		go o.janitor(every)
	}
	return o
}

// Put adds it to its recipient's queue (its Expires set from the TTL) and starts delivery when nothing runs.
func (o *Outbox) Put(it *Item) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errClosed
	}
	q := o.queues[it.To]
	if q == nil {
		q = &queue{}
		o.queues[it.To] = q
	}
	if len(q.items) >= o.cfg.PerUser {
		return ErrQueueFull
	}
	if o.bytes+it.size() > o.cfg.MaxBytes {
		return ErrNoSpace
	}
	it.Expires = o.now().Add(o.cfg.TTL)
	q.items = append(q.items, it)
	o.bytes += it.size()
	if !q.busy && !o.now().Before(q.retryAt) {
		o.startLocked(it.To, q)
	}
	return nil
}

// Wake delivers what waits for user now (they registered).
func (o *Outbox) Wake(user string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if q := o.queues[user]; q != nil && !q.busy && !o.closed && len(q.items) > 0 {
		o.startLocked(user, q)
	}
}

// Waiting is the number of items waiting for user.
func (o *Outbox) Waiting(user string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if q := o.queues[user]; q != nil {
		return len(q.items)
	}
	return 0
}

// busy is whether a worker is delivering user's queue now.
func (o *Outbox) busy(user string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	q := o.queues[user]
	return q != nil && q.busy
}

// Close stops delivery; it returns once the workers have stopped (an answer awaited ends at its timeout).
func (o *Outbox) Close() {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	o.closed = true
	close(o.stop)
	o.mu.Unlock()
	o.wg.Wait()
}

func (o *Outbox) startLocked(user string, q *queue) {
	q.busy = true
	q.retryAt = time.Time{}
	o.wg.Add(1)
	go o.drain(user)
}

// drain delivers user's items in order, one at a time, until the queue is empty or a delivery fails (then it waits
// for Wake or the retry time). The courier is called without the lock held.
func (o *Outbox) drain(user string) {
	defer o.wg.Done()
	for {
		o.mu.Lock()
		q := o.queues[user]
		if o.closed || q == nil || len(q.items) == 0 {
			if q != nil {
				q.busy = false
				if len(q.items) == 0 {
					delete(o.queues, user)
				}
			}
			o.mu.Unlock()
			return
		}
		it := q.items[0]
		o.mu.Unlock()

		if !o.courier.Reachable(user) {
			o.park(user)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), o.cfg.Timeout)
		err := o.courier.Deliver(ctx, it)
		cancel()
		switch {
		case err == nil:
			o.remove(user, it, 0)
		case errors.Is(err, ErrRefused):
			o.remove(user, it, DropRefused)
		default:
			o.park(user)
			return
		}
	}
}

// park stops user's worker until Wake or the retry time.
func (o *Outbox) park(user string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if q := o.queues[user]; q != nil {
		q.busy = false
		q.retryAt = o.now().Add(o.cfg.Retry)
	}
}

// remove takes it out of user's queue (the janitor may have done so already, if it expired in flight).
func (o *Outbox) remove(user string, it *Item, why DropReason) {
	o.mu.Lock()
	found := false
	if q := o.queues[user]; q != nil {
		for i, x := range q.items {
			if x == it {
				q.items = append(q.items[:i], q.items[i+1:]...)
				o.bytes -= it.size()
				found = true
				break
			}
		}
	}
	o.mu.Unlock()
	if found && why != 0 && o.onDrop != nil {
		o.onDrop(it, why)
	}
}

// janitor drops expired items and restarts parked queues whose retry time has come.
func (o *Outbox) janitor(every time.Duration) {
	defer o.wg.Done()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-o.stop:
			return
		case <-tick.C:
			o.sweep()
		}
	}
}

func (o *Outbox) sweep() {
	now := o.now()
	var dropped []*Item
	o.mu.Lock()
	for user, q := range o.queues {
		keep := q.items[:0]
		for _, it := range q.items {
			if now.After(it.Expires) {
				dropped = append(dropped, it)
				o.bytes -= it.size()
				continue
			}
			keep = append(keep, it)
		}
		for i := len(keep); i < len(q.items); i++ {
			q.items[i] = nil
		}
		q.items = keep
		switch {
		case q.busy:
		case len(q.items) == 0:
			delete(o.queues, user)
		case !q.retryAt.IsZero() && !now.Before(q.retryAt) && !o.closed:
			o.startLocked(user, q)
		}
	}
	o.mu.Unlock()
	if o.onDrop != nil {
		for _, it := range dropped {
			o.onDrop(it, DropExpired)
		}
	}
}
