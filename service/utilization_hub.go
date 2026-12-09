package service

import (
	"encoding/json"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/IceWhaleTech/CasaOS/model"
)

// UtilizationHub collects system utilization metrics on demand and broadcasts
// them to subscribed clients. Collection runs only while at least one
// subscriber is connected.
type UtilizationHub struct {
	mu          sync.Mutex
	subscribers map[uint64]chan []byte
	nextID      uint64
	lastPayload []byte
	lastData    map[string]interface{}
	lastUpdated time.Time
	stopCh      chan struct{}
	interval    time.Duration
	collectFn   func() map[string]interface{}
}

// Utilization is the shared hub used by the HTTP and SSE utilization endpoints.
var Utilization = NewUtilizationHub(5*time.Second, nil)

// NewUtilizationHub creates a UtilizationHub with the given tick interval and
// optional collector function (defaults to collectSystemUtilization).
func NewUtilizationHub(interval time.Duration, collectFn func() map[string]interface{}) *UtilizationHub {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if collectFn == nil {
		collectFn = collectSystemUtilization
	}
	return &UtilizationHub{
		subscribers: make(map[uint64]chan []byte),
		interval:    interval,
		collectFn:   collectFn,
	}
}

// GetSnapshot returns a cached utilization snapshot if fresh within interval,
// or collects a new snapshot and stores it in memory.
func (h *UtilizationHub) GetSnapshot() map[string]interface{} {
	h.mu.Lock()
	if h.lastData != nil && time.Since(h.lastUpdated) < h.interval {
		snap := copyMap(h.lastData)
		h.mu.Unlock()
		return snap
	}
	h.mu.Unlock()

	data := h.collectFn()
	payload, _ := json.Marshal(data)

	h.mu.Lock()
	h.lastData = data
	h.lastPayload = payload
	h.lastUpdated = time.Now()
	snap := copyMap(h.lastData)
	h.mu.Unlock()
	return snap
}

// Subscribe registers a client channel and returns its ID, receive channel, and
// the initial JSON payload. Starts the background ticker on 0 -> 1 transition.
func (h *UtilizationHub) Subscribe() (uint64, <-chan []byte, []byte) {
	h.mu.Lock()
	needsCollect := h.lastPayload == nil || time.Since(h.lastUpdated) >= h.interval
	h.mu.Unlock()

	var collectedData map[string]interface{}
	var collectedPayload []byte
	if needsCollect {
		collectedData = h.collectFn()
		collectedPayload, _ = json.Marshal(collectedData)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if needsCollect && (h.lastPayload == nil || time.Since(h.lastUpdated) >= h.interval) {
		h.lastData = collectedData
		h.lastPayload = collectedPayload
		h.lastUpdated = time.Now()
	}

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

// Unsubscribe removes a client channel and stops the background ticker on 1 -> 0.
func (h *UtilizationHub) Unsubscribe(id uint64) {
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
func (h *UtilizationHub) SubscriberCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subscribers)
}

// IsRunning reports whether the background collection loop is active.
func (h *UtilizationHub) IsRunning() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopCh != nil
}

func (h *UtilizationHub) runLoop(stopCh chan struct{}) {
	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			data := h.collectFn()
			payload, err := json.Marshal(data)
			if err != nil {
				continue
			}

			h.mu.Lock()
			if h.stopCh != stopCh {
				h.mu.Unlock()
				return
			}
			h.lastData = data
			h.lastPayload = payload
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

func copyMap(src map[string]interface{}) map[string]interface{} {
	if src == nil {
		return nil
	}
	dst := make(map[string]interface{}, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func collectSystemUtilization() map[string]interface{} {
	sys := MyService.System()
	data := make(map[string]interface{})

	cpuPercent := sys.GetCpuPercent()
	num := sys.GetCpuCoreNum()

	var cpuModel string
	if ss, ok := sys.(*systemService); ok {
		cpuModel = ss.getCpuModel()
	} else {
		cpuModel = "arm"
		if info := sys.GetCpuInfo(); len(info) > 0 {
			modelName := strings.ToLower(strings.TrimSpace(info[0].ModelName))
			if strings.Contains(modelName, "intel") {
				cpuModel = "intel"
			} else if strings.Contains(modelName, "amd") {
				cpuModel = "amd"
			}
		}
	}

	cpuData := map[string]interface{}{
		"percent":     cpuPercent,
		"num":         num,
		"temperature": sys.GetCPUTemperature(),
		"power":       sys.GetCPUPower(),
		"model":       cpuModel,
	}

	data["cpu"] = cpuData
	data["mem"] = sys.GetMemInfo()

	netList := sys.GetNetInfo()
	newNet := make([]model.IOCountersStat, 0, len(netList))
	nets := sys.GetNet(true)
	netSet := make(map[string]struct{}, len(nets))
	for _, netCardName := range nets {
		netSet[netCardName] = struct{}{}
	}
	now := time.Now().Unix()
	for _, n := range netList {
		if _, ok := netSet[n.Name]; ok {
			item := *(*model.IOCountersStat)(unsafe.Pointer(&n))
			item.State = strings.TrimSpace(sys.GetNetState(n.Name))
			item.Time = now
			newNet = append(newNet, item)
		}
	}

	data["net"] = newNet

	systemMap := MyService.Notify().GetSystemTempMap()
	systemMap.Range(func(key, value interface{}) bool {
		if k, ok := key.(string); ok {
			data[k] = value
		}
		return true
	})

	return data
}
