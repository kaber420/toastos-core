// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package ondemand

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCacheSingleflightAndTTL(t *testing.T) {
	var calls atomic.Int32
	cache := NewCache[int32](80*time.Millisecond, func() (int32, error) {
		time.Sleep(20 * time.Millisecond)
		return calls.Add(1), nil
	})

	var wg sync.WaitGroup
	results := make([]int32, 8)
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			v, err := cache.Get()
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			results[idx] = v
		}(i)
	}
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("expected 1 singleflight load across 8 callers, got %d", calls.Load())
	}
	for i, v := range results {
		if v != 1 {
			t.Fatalf("caller %d got %d, expected 1", i, v)
		}
	}

	// Still cached within TTL
	v, _ := cache.Get()
	if v != 1 || calls.Load() != 1 {
		t.Fatalf("expected cached value 1, got v=%d calls=%d", v, calls.Load())
	}

	// Explicit invalidate forces reload
	cache.Invalidate()
	v, _ = cache.Get()
	if v != 2 || calls.Load() != 2 {
		t.Fatalf("expected reload after invalidate, got v=%d calls=%d", v, calls.Load())
	}
}

func TestHubSingleflightAndLifecycle(t *testing.T) {
	var calls atomic.Int32
	hub := NewHub[map[string]int32](50*time.Millisecond, func() map[string]int32 {
		time.Sleep(15 * time.Millisecond)
		return map[string]int32{"seq": calls.Add(1)}
	}, nil)

	if hub.IsRunning() {
		t.Fatalf("expected hub idle initially")
	}

	// Concurrent Subscribe calls should deduplicate initial collection
	const n = 5
	ids := make([]uint64, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, _, _ := hub.Subscribe()
			ids[idx] = id
		}(i)
	}
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("expected 1 initial collection for %d concurrent subscribers, got %d", n, calls.Load())
	}
	if !hub.IsRunning() || hub.SubscriberCount() != n {
		t.Fatalf("expected running hub with %d subscribers, got running=%v count=%d", n, hub.IsRunning(), hub.SubscriberCount())
	}

	for _, id := range ids {
		hub.Unsubscribe(id)
	}
	if hub.IsRunning() || hub.SubscriberCount() != 0 {
		t.Fatalf("expected hub stopped after all unsubscribes")
	}
}
