package service

import (
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"
)

func TestUtilizationHubLifecycleAndCache(t *testing.T) {
	var calls atomic.Int32
	hub := NewUtilizationHub(40*time.Millisecond, func() map[string]interface{} {
		n := calls.Add(1)
		return map[string]interface{}{
			"seq": n,
		}
	})

	if hub.IsRunning() {
		t.Fatalf("expected hub to be idle before any subscriber")
	}
	if hub.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers, got %d", hub.SubscriberCount())
	}

	// 0 -> 1: starts loop and collects once for initial payload
	id1, ch1, init1 := hub.Subscribe()
	if !hub.IsRunning() {
		t.Fatalf("expected hub loop to be running after first subscribe")
	}
	if hub.SubscriberCount() != 1 {
		t.Fatalf("expected 1 subscriber, got %d", hub.SubscriberCount())
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 collection on initial subscribe, got %d", calls.Load())
	}
	var m1 map[string]interface{}
	if err := json.Unmarshal(init1, &m1); err != nil || m1["seq"] != float64(1) {
		t.Fatalf("unexpected initial payload: %s (err=%v)", string(init1), err)
	}

	// 1 -> 2: second subscriber reuses cached payload without extra collection
	id2, ch2, init2 := hub.Subscribe()
	if hub.SubscriberCount() != 2 {
		t.Fatalf("expected 2 subscribers, got %d", hub.SubscriberCount())
	}
	if calls.Load() != 1 {
		t.Fatalf("expected cached reuse for second subscriber (calls=%d)", calls.Load())
	}
	if string(init2) != string(init1) {
		t.Fatalf("expected second subscriber to receive same cached payload")
	}

	// Wait for one broadcast tick: both subscribers should receive seq=2
	select {
	case msg := <-ch1:
		var m map[string]interface{}
		if err := json.Unmarshal(msg, &m); err != nil || m["seq"] != float64(2) {
			t.Fatalf("ch1 expected seq=2, got %s", string(msg))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("timed out waiting for ch1 tick")
	}

	select {
	case msg := <-ch2:
		var m map[string]interface{}
		if err := json.Unmarshal(msg, &m); err != nil || m["seq"] != float64(2) {
			t.Fatalf("ch2 expected seq=2, got %s", string(msg))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("timed out waiting for ch2 tick")
	}

	// 2 -> 1: still running
	hub.Unsubscribe(id1)
	if !hub.IsRunning() || hub.SubscriberCount() != 1 {
		t.Fatalf("expected hub to remain running with 1 subscriber")
	}

	// 1 -> 0: stops loop
	hub.Unsubscribe(id2)
	if hub.IsRunning() || hub.SubscriberCount() != 0 {
		t.Fatalf("expected hub to stop when subscriber count reaches 0")
	}

	callsAfterStop := calls.Load()
	time.Sleep(120 * time.Millisecond)
	if calls.Load() != callsAfterStop {
		t.Fatalf("expected 0 collections after last unsubscribe, before=%d after=%d", callsAfterStop, calls.Load())
	}
}

func TestUtilizationHubGetSnapshotCache(t *testing.T) {
	var calls atomic.Int32
	hub := NewUtilizationHub(200*time.Millisecond, func() map[string]interface{} {
		n := calls.Add(1)
		return map[string]interface{}{"seq": n}
	})

	s1 := hub.GetSnapshot()
	s2 := hub.GetSnapshot()
	if calls.Load() != 1 {
		t.Fatalf("expected 1 collection for two rapid GetSnapshot calls, got %d", calls.Load())
	}
	if s1["seq"] != int32(1) || s2["seq"] != int32(1) {
		t.Fatalf("unexpected snapshot values: s1=%v s2=%v", s1, s2)
	}

	time.Sleep(220 * time.Millisecond)
	s3 := hub.GetSnapshot()
	if calls.Load() != 2 || s3["seq"] != int32(2) {
		t.Fatalf("expected cache refresh after interval, calls=%d s3=%v", calls.Load(), s3)
	}
}
