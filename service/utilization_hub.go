package service

import (
	"encoding/json"
	"strings"
	"time"
	"unsafe"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/ondemand"
)

// UtilizationHub collects system utilization metrics on demand and broadcasts
// them to subscribed clients. Collection runs only while at least one
// subscriber is connected.
type UtilizationHub struct {
	hub *ondemand.Hub[map[string]interface{}]
}

// Utilization is the shared hub used by the HTTP and SSE utilization endpoints.
var Utilization = NewUtilizationHub(5*time.Second, nil)

// NewUtilizationHub creates a UtilizationHub with the given tick interval and
// optional collector function (defaults to collectSystemUtilization).
func NewUtilizationHub(interval time.Duration, collectFn func() map[string]interface{}) *UtilizationHub {
	if collectFn == nil {
		collectFn = collectSystemUtilization
	}
	return &UtilizationHub{
		hub: ondemand.NewHub[map[string]interface{}](interval, collectFn, nil),
	}
}

// GetSnapshot returns a cached utilization snapshot if fresh within interval,
// or collects a new snapshot and stores it in memory.
func (h *UtilizationHub) GetSnapshot() map[string]interface{} {
	return copyMap(h.hub.GetSnapshot())
}

// Subscribe registers a client channel and returns its ID, receive channel, and
// the initial JSON payload. Starts the background ticker on 0 -> 1 transition.
func (h *UtilizationHub) Subscribe() (uint64, <-chan []byte, []byte) {
	return h.hub.Subscribe()
}

// Unsubscribe removes a client channel and stops the background ticker on 1 -> 0.
func (h *UtilizationHub) Unsubscribe(id uint64) {
	h.hub.Unsubscribe(id)
}

// SubscriberCount returns the number of active subscribers.
func (h *UtilizationHub) SubscriberCount() int {
	return h.hub.SubscriberCount()
}

// IsRunning reports whether the background collection loop is active.
func (h *UtilizationHub) IsRunning() bool {
	return h.hub.IsRunning()
}

// ParseFields parses a comma-separated ?fields= query parameter into a lookup set.
func ParseFields(raw string) map[string]struct{} {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	set := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		if k := strings.TrimSpace(p); k != "" {
			set[k] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// FilterUtilizationMap returns a shallow copy restricted to the requested fields.
func FilterUtilizationMap(src map[string]interface{}, fields map[string]struct{}) map[string]interface{} {
	if len(fields) == 0 || src == nil {
		return src
	}
	dst := make(map[string]interface{}, len(fields))
	for k := range fields {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
	return dst
}

// FilterUtilizationPayload filters an encoded JSON object payload by fields.
// When fields is empty, the original payload is returned without decoding.
func FilterUtilizationPayload(payload []byte, fields map[string]struct{}) []byte {
	if len(fields) == 0 || len(payload) == 0 {
		return payload
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(payload, &obj); err != nil {
		return payload
	}
	filtered := make(map[string]json.RawMessage, len(fields))
	for k := range fields {
		if v, ok := obj[k]; ok {
			filtered[k] = v
		}
	}
	out, err := json.Marshal(filtered)
	if err != nil {
		return payload
	}
	return out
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

	nativeStorageOK := false
	if snap, err := GetNativeStorageMetrics(); err == nil {
		data["sys_disk"] = snap.SysDisk
		data["sys_usb"] = snap.SysUSB
		nativeStorageOK = true
	}

	systemMap := MyService.Notify().GetSystemTempMap()
	systemMap.Range(func(key, value interface{}) bool {
		if k, ok := key.(string); ok {
			if nativeStorageOK && (k == "sys_disk" || k == "sys_usb") {
				return true
			}
			data[k] = value
		}
		return true
	})

	return data
}
