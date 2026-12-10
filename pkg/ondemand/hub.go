// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package ondemand

import (
	"encoding/json"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Cache stores a lazily loaded value with TTL expiration and singleflight
// deduplication so concurrent callers share a single load execution.
type Cache[T any] struct {
	mu      sync.Mutex
	ttl     time.Duration
	loadFn  func() (T, error)
	value   T
	hasVal  bool
	updated time.Time
	sf      singleflight.Group
}

// NewCache creates a TTL cache backed by loadFn.
func NewCache[T any](ttl time.Duration, loadFn func() (T, error)) *Cache[T] {
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	return &Cache[T]{
		ttl:    ttl,
		loadFn: loadFn,
	}
}

// Get returns the cached value if fresh within TTL, otherwise invokes loadFn
// once across concurrent callers.
func (c *Cache[T]) Get() (T, error) {
	c.mu.Lock()
	if c.hasVal && time.Since(c.updated) < c.ttl {
		v := c.value
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()

	res, err, _ := c.sf.Do("load", func() (interface{}, error) {
		c.mu.Lock()
		if c.hasVal && time.Since(c.updated) < c.ttl {
			v := c.value
			c.mu.Unlock()
			return v, nil
		}
		c.mu.Unlock()

		v, err := c.loadFn()
		if err != nil {
			var zero T
			return zero, err
		}

		c.mu.Lock()
		c.value = v
		c.hasVal = true
		c.updated = time.Now()
		c.mu.Unlock()
		return v, nil
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return res.(T), nil
}

// Invalidate clears the cached entry so the next Get reloads fresh data.
func (c *Cache[T]) Invalidate() {
	c.mu.Lock()
	c.hasVal = false
	c.updated = time.Time{}
	c.mu.Unlock()
}

// Hub collects values on demand and broadcasts encoded payloads to subscribers.
// The background ticker runs only while at least one subscriber is connected.
type Hub[T any] struct {
	mu          sync.Mutex
	subscribers map[uint64]chan []byte
	nextID      uint64
	lastValue   T
	hasValue    bool
	lastPayload []byte
	lastUpdated time.Time
	stopCh      chan struct{}
	interval    time.Duration
	collectFn   func() T
	encodeFn    func(T) ([]byte, error)
	sf          singleflight.Group
}

// NewHub creates an on-demand Hub with the given collection interval and
// collector function. If encodeFn is nil, json.Marshal is used.
func NewHub[T any](interval time.Duration, collectFn func() T, encodeFn func(T) ([]byte, error)) *Hub[T] {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if encodeFn == nil {
		encodeFn = func(v T) ([]byte, error) {
			return json.Marshal(v)
		}
	}
	return &Hub[T]{
		subscribers: make(map[uint64]chan []byte),
		interval:    interval,
		collectFn:   collectFn,
		encodeFn:    encodeFn,
	}
}

func (h *Hub[T]) collectOnce() (T, []byte) {
	type result struct {
		val     T
		payload []byte
	}
	res, _, _ := h.sf.Do("collect", func() (interface{}, error) {
		h.mu.Lock()
		if h.hasValue && time.Since(h.lastUpdated) < h.interval {
			r := result{val: h.lastValue, payload: h.lastPayload}
			h.mu.Unlock()
			return r, nil
		}
		h.mu.Unlock()

		val := h.collectFn()
		payload, _ := h.encodeFn(val)

		h.mu.Lock()
		h.lastValue = val
		h.lastPayload = payload
		h.hasValue = true
		h.lastUpdated = time.Now()
		h.mu.Unlock()

		return result{val: val, payload: payload}, nil
	})
	r := res.(result)
	return r.val, r.payload
}

// GetSnapshot returns the cached value if fresh within interval, otherwise
// collects a new value using singleflight deduplication.
func (h *Hub[T]) GetSnapshot() T {
	h.mu.Lock()
	if h.hasValue && time.Since(h.lastUpdated) < h.interval {
		v := h.lastValue
		h.mu.Unlock()
		return v
	}
	h.mu.Unlock()

	val, _ := h.collectOnce()
	return val
}

// Subscribe registers a subscriber channel and returns its ID, channel, and
// initial encoded payload. Starts the background ticker on 0 -> 1 transition.
func (h *Hub[T]) Subscribe() (uint64, <-chan []byte, []byte) {
	h.mu.Lock()
	needsCollect := !h.hasValue || time.Since(h.lastUpdated) >= h.interval
	h.mu.Unlock()

	if needsCollect {
		h.collectOnce()
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.nextID++
	id := h.nextID
	ch := make(chan []byte, 2)
	h.subscribers[id] = ch

	initial := make([]byte, len(h.lastPayload))
	copy(initial, h.lastPayload)

	if len(h.subscribers) == 1 && h.stopCh == nil {
		stopCh := make(chan struct{})
		h.stopCh = stopCh
		go h.runLoop(stopCh)
	}

	return id, ch, initial
}

// Unsubscribe removes a subscriber and stops the background ticker on 1 -> 0.
func (h *Hub[T]) Unsubscribe(id uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if ch, ok := h.subscribers[id]; ok {
		delete(h.subscribers, id)
		close(ch)
	}

	if len(h.subscribers) == 0 && h.stopCh != nil {
		close(h.stopCh)
		h.stopCh = nil
	}
}

// SubscriberCount returns the number of active subscribers.
func (h *Hub[T]) SubscriberCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subscribers)
}

// IsRunning reports whether the background collection loop is active.
func (h *Hub[T]) IsRunning() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopCh != nil
}

func (h *Hub[T]) runLoop(stopCh chan struct{}) {
	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			val := h.collectFn()
			payload, err := h.encodeFn(val)
			if err != nil {
				continue
			}

			h.mu.Lock()
			if h.stopCh != stopCh {
				h.mu.Unlock()
				return
			}
			h.lastValue = val
			h.lastPayload = payload
			h.hasValue = true
			h.lastUpdated = time.Now()
			for _, ch := range h.subscribers {
				select {
				case ch <- payload:
				default:
				}
			}
			h.mu.Unlock()
		}
	}
}
