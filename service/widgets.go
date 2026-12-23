// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IceWhaleTech/CasaOS/pkg/config"
	"github.com/IceWhaleTech/CasaOS/pkg/ondemand"
	"github.com/tidwall/gjson"
)

const (
	widgetTimeout     = 4 * time.Second
	widgetMaxBytes    = 256 << 10
	widgetMinRefresh  = 3
	widgetMaxRefresh  = 3600
	widgetDefRefresh  = 30
	widgetFastRefresh = 5
	widgetMaxHistory  = 20
	widgetMaxFields   = 30
	widgetConcurrency = 4
	dockerSocketPath  = "/var/run/docker.sock"
)

var (
	ErrWidgetNotFound = errors.New("widget not found")
	ErrWidgetInvalid  = errors.New("invalid widget configuration")
)

type WidgetBlock struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"` // stat | gauge | bar | sparkline | list | carousel | button
	Label        string   `json:"label"`
	Field        string   `json:"field"`
	Unit         string   `json:"unit,omitempty"`
	Span         int      `json:"span"` // 1 or 2
	WarnAbove    *float64 `json:"warn_above,omitempty"`
	CritAbove    *float64 `json:"crit_above,omitempty"`
	LabelField   string   `json:"label_field,omitempty"`
	ValueField   string   `json:"value_field,omitempty"`
	SubField     string   `json:"sub_field,omitempty"`
	Limit        int      `json:"limit,omitempty"`
	ActionMethod string   `json:"action_method,omitempty"`
	ActionURL    string   `json:"action_url,omitempty"`
	ActionBody   string   `json:"action_body,omitempty"`
	DockerAction string   `json:"docker_action,omitempty"`
	Confirm      bool     `json:"confirm,omitempty"`
}

type WidgetListItem struct {
	Label    string `json:"label"`
	Value    string `json:"value,omitempty"`
	Sub      string `json:"sub,omitempty"`
	Severity string `json:"severity"`
}

type WidgetConfig struct {
	ID         string        `json:"id"`
	Title      string        `json:"title"`
	Size       string        `json:"size"` // 1x1 | 2x1 | 2x2
	Type       string        `json:"type"` // host | custom_api | docker
	LinkedApp  string        `json:"linked_app,omitempty"`
	URL        string        `json:"url,omitempty"`
	Host       string        `json:"host,omitempty"`
	ProbeMode  string        `json:"probe_mode,omitempty"` // http | tcp
	Container  string        `json:"container,omitempty"`
	AuthType   string        `json:"auth_type,omitempty"` // none | bearer | header
	AuthHeader string        `json:"auth_header,omitempty"`
	Token      string        `json:"token,omitempty"`
	RefreshSec int           `json:"refresh_sec"`
	LinkURL    string        `json:"link_url,omitempty"`
	Blocks     []WidgetBlock `json:"blocks"`
}

type WidgetPublic struct {
	ID         string        `json:"id"`
	Title      string        `json:"title"`
	Size       string        `json:"size"`
	Type       string        `json:"type"`
	LinkedApp  string        `json:"linked_app,omitempty"`
	URL        string        `json:"url,omitempty"`
	Host       string        `json:"host,omitempty"`
	ProbeMode  string        `json:"probe_mode,omitempty"`
	Container  string        `json:"container,omitempty"`
	AuthType   string        `json:"auth_type,omitempty"`
	AuthHeader string        `json:"auth_header,omitempty"`
	HasToken   bool          `json:"has_token"`
	RefreshSec int           `json:"refresh_sec"`
	LinkURL    string        `json:"link_url,omitempty"`
	Blocks     []WidgetBlock `json:"blocks"`
}

type WidgetBlockValue struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Label    string           `json:"label"`
	Value    string           `json:"value"`
	Numeric  *float64         `json:"numeric,omitempty"`
	Unit     string           `json:"unit,omitempty"`
	Span     int              `json:"span"`
	Severity string           `json:"severity"` // ok | warn | crit | muted
	History  []float64        `json:"history,omitempty"`
	Items    []WidgetListItem `json:"items,omitempty"`
	Confirm  bool             `json:"confirm,omitempty"`
}

type WidgetData struct {
	ID        string             `json:"id"`
	Status    string             `json:"status"` // ok | warn | error
	Error     string             `json:"error,omitempty"`
	UpdatedAt int64              `json:"updated_at"`
	Blocks    []WidgetBlockValue `json:"blocks"`
}

type WidgetTestRequest struct {
	WidgetConfig
	ExistingID string `json:"existing_id,omitempty"`
}

type WidgetTestResponse struct {
	Data   WidgetData `json:"data"`
	Fields []string   `json:"fields,omitempty"`
}

type widgetsStoreFile struct {
	Widgets []WidgetConfig `json:"widgets"`
}

type dockerCPUSample struct {
	cpuTotal float64
	sysTotal float64
}

type DockerContainerInfo struct {
	Name    string `json:"name"`
	Project string `json:"project,omitempty"`
	State   string `json:"state"`
	Image   string `json:"image,omitempty"`
}

type WidgetsManager struct {
	mu      sync.RWMutex
	path    string
	loaded  bool
	widgets []WidgetConfig
	caches  map[string]*ondemand.Cache[WidgetData]
	history map[string][]float64
	prevCPU map[string]dockerCPUSample
}

var Widgets = NewWidgetsManager("")

func NewWidgetsManager(filePath string) *WidgetsManager {
	return &WidgetsManager{
		path:    filePath,
		caches:  make(map[string]*ondemand.Cache[WidgetData]),
		history: make(map[string][]float64),
		prevCPU: make(map[string]dockerCPUSample),
	}
}

func (m *WidgetsManager) resolvePath() string {
	if m.path != "" {
		return m.path
	}
	if dir := strings.TrimSpace(config.AppInfo.DBPath); dir != "" {
		return filepath.Join(dir, "widgets.json")
	}
	return "/var/lib/casaos/db/widgets.json"
}

func (m *WidgetsManager) ensureLoadedLocked() error {
	if m.loaded {
		return nil
	}
	p := m.resolvePath()
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			m.widgets = []WidgetConfig{}
			m.loaded = true
			return nil
		}
		return err
	}
	var sf widgetsStoreFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		m.widgets = []WidgetConfig{}
		m.loaded = true
		return nil
	}
	if sf.Widgets == nil {
		sf.Widgets = []WidgetConfig{}
	}
	m.widgets = sf.Widgets
	m.loaded = true
	return nil
}

func (m *WidgetsManager) saveLocked() error {
	p := m.resolvePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(widgetsStoreFile{Widgets: m.widgets}, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func toPublic(c WidgetConfig) WidgetPublic {
	blocks := make([]WidgetBlock, len(c.Blocks))
	copy(blocks, c.Blocks)
	return WidgetPublic{
		ID:         c.ID,
		Title:      c.Title,
		Size:       c.Size,
		Type:       c.Type,
		LinkedApp:  c.LinkedApp,
		URL:        c.URL,
		Host:       c.Host,
		ProbeMode:  c.ProbeMode,
		Container:  c.Container,
		AuthType:   c.AuthType,
		AuthHeader: c.AuthHeader,
		HasToken:   c.Token != "",
		RefreshSec: c.RefreshSec,
		LinkURL:    c.LinkURL,
		Blocks:     blocks,
	}
}

func randomWidgetID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "w_" + hex.EncodeToString(b)
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

func normalizeWidgetConfig(c *WidgetConfig, requireID bool) error {
	c.Title = strings.TrimSpace(c.Title)
	if c.Title == "" {
		return fmt.Errorf("%w: title is required", ErrWidgetInvalid)
	}
	if c.ID == "" {
		if requireID {
			return fmt.Errorf("%w: id is required", ErrWidgetInvalid)
		}
		c.ID = randomWidgetID()
	}

	switch c.Size {
	case "1x1", "2x1", "2x2":
	default:
		c.Size = "1x1"
	}

	if c.RefreshSec == 0 {
		if c.Type == "system" || c.Type == "docker" {
			c.RefreshSec = widgetFastRefresh
		} else {
			c.RefreshSec = widgetDefRefresh
		}
	}
	if c.RefreshSec < widgetMinRefresh {
		c.RefreshSec = widgetMinRefresh
	}
	if c.RefreshSec > widgetMaxRefresh {
		c.RefreshSec = widgetMaxRefresh
	}

	c.LinkURL = strings.TrimSpace(c.LinkURL)
	if c.LinkURL != "" && !isValidHTTPURL(c.LinkURL) {
		c.LinkURL = ""
	}

	switch c.Type {
	case "system":
		// Uses native ToastOS UtilizationHub + disk stats; no target URL required.
	case "host":
		if c.ProbeMode != "tcp" {
			c.ProbeMode = "http"
		}
		if c.ProbeMode == "tcp" {
			c.Host = strings.TrimSpace(c.Host)
			if _, _, err := net.SplitHostPort(c.Host); err != nil {
				return fmt.Errorf("%w: tcp host must be host:port", ErrWidgetInvalid)
			}
		} else {
			c.URL = strings.TrimSpace(c.URL)
			if !isValidHTTPURL(c.URL) {
				return fmt.Errorf("%w: valid http/https url is required", ErrWidgetInvalid)
			}
		}
	case "custom_api":
		c.URL = strings.TrimSpace(c.URL)
		if !isValidHTTPURL(c.URL) {
			return fmt.Errorf("%w: valid http/https url is required", ErrWidgetInvalid)
		}
		switch c.AuthType {
		case "bearer", "header":
		default:
			c.AuthType = "none"
		}
		if c.AuthType == "header" && strings.TrimSpace(c.AuthHeader) == "" {
			c.AuthHeader = "X-API-Key"
		}
	case "docker":
		c.Container = strings.TrimSpace(c.Container)
		if c.Container == "" {
			return fmt.Errorf("%w: container name is required", ErrWidgetInvalid)
		}
	default:
		return fmt.Errorf("%w: unsupported widget type", ErrWidgetInvalid)
	}

	if len(c.Blocks) == 0 {
		return fmt.Errorf("%w: at least one block is required", ErrWidgetInvalid)
	}
	if len(c.Blocks) > 8 {
		c.Blocks = c.Blocks[:8]
	}
	for i := range c.Blocks {
		b := &c.Blocks[i]
		if strings.TrimSpace(b.ID) == "" {
			b.ID = fmt.Sprintf("b%d", i+1)
		}
		switch b.Type {
		case "stat", "gauge", "bar", "sparkline", "list", "carousel", "button":
		default:
			b.Type = "stat"
		}
		b.Label = strings.TrimSpace(b.Label)
		b.Field = strings.TrimSpace(b.Field)
		b.Unit = strings.TrimSpace(b.Unit)
		b.LabelField = strings.TrimSpace(b.LabelField)
		b.ValueField = strings.TrimSpace(b.ValueField)
		b.SubField = strings.TrimSpace(b.SubField)
		b.ActionURL = strings.TrimSpace(b.ActionURL)
		b.ActionMethod = strings.ToUpper(strings.TrimSpace(b.ActionMethod))
		b.DockerAction = strings.ToLower(strings.TrimSpace(b.DockerAction))
		if b.Type == "list" || b.Type == "carousel" {
			if b.Limit <= 0 {
				b.Limit = 5
			}
			if b.Limit > 20 {
				b.Limit = 20
			}
		}
		if b.Type == "button" {
			if c.Type == "custom_api" {
				if !isValidHTTPURL(b.ActionURL) {
					return fmt.Errorf("%w: button action_url must be a valid http/https url", ErrWidgetInvalid)
				}
				switch b.ActionMethod {
				case http.MethodPost, http.MethodPut, http.MethodDelete:
				default:
					b.ActionMethod = http.MethodPost
				}
			} else if c.Type == "docker" {
				switch b.DockerAction {
				case "restart", "start", "stop":
				default:
					b.DockerAction = "restart"
				}
			}
		}
		if b.Span != 1 && b.Span != 2 {
			if b.Type == "bar" || b.Type == "sparkline" || b.Type == "list" || b.Type == "carousel" {
				b.Span = 2
			} else {
				b.Span = 1
			}
		}
	}
	return nil
}

func (m *WidgetsManager) List() ([]WidgetPublic, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLoadedLocked(); err != nil {
		return nil, err
	}
	out := make([]WidgetPublic, 0, len(m.widgets))
	for _, w := range m.widgets {
		out = append(out, toPublic(w))
	}
	return out, nil
}

func (m *WidgetsManager) Create(cfg WidgetConfig) (WidgetPublic, error) {
	cfg.ID = ""
	if err := normalizeWidgetConfig(&cfg, false); err != nil {
		return WidgetPublic{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLoadedLocked(); err != nil {
		return WidgetPublic{}, err
	}
	m.widgets = append(m.widgets, cfg)
	if err := m.saveLocked(); err != nil {
		m.widgets = m.widgets[:len(m.widgets)-1]
		return WidgetPublic{}, err
	}
	delete(m.caches, cfg.ID)
	return toPublic(cfg), nil
}

func (m *WidgetsManager) Update(id string, cfg WidgetConfig) (WidgetPublic, error) {
	cfg.ID = id
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLoadedLocked(); err != nil {
		return WidgetPublic{}, err
	}
	idx := -1
	for i := range m.widgets {
		if m.widgets[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return WidgetPublic{}, ErrWidgetNotFound
	}
	// Preserve stored token when left empty (write-only contract).
	if cfg.Token == "" && cfg.AuthType != "none" {
		cfg.Token = m.widgets[idx].Token
	}
	if cfg.AuthType == "none" {
		cfg.Token = ""
	}
	if err := normalizeWidgetConfig(&cfg, true); err != nil {
		return WidgetPublic{}, err
	}
	prev := m.widgets[idx]
	m.widgets[idx] = cfg
	if err := m.saveLocked(); err != nil {
		m.widgets[idx] = prev
		return WidgetPublic{}, err
	}
	delete(m.caches, id)
	m.clearHistoryLocked(id)
	return toPublic(cfg), nil
}

func (m *WidgetsManager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLoadedLocked(); err != nil {
		return err
	}
	idx := -1
	for i := range m.widgets {
		if m.widgets[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ErrWidgetNotFound
	}
	prev := make([]WidgetConfig, len(m.widgets))
	copy(prev, m.widgets)
	m.widgets = append(m.widgets[:idx], m.widgets[idx+1:]...)
	if err := m.saveLocked(); err != nil {
		m.widgets = prev
		return err
	}
	delete(m.caches, id)
	m.clearHistoryLocked(id)
	return nil
}

func (m *WidgetsManager) clearHistoryLocked(widgetID string) {
	prefix := widgetID + ":"
	for k := range m.history {
		if strings.HasPrefix(k, prefix) {
			delete(m.history, k)
		}
	}
}

func (m *WidgetsManager) recordHistory(widgetID, blockID string, val float64) []float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := widgetID + ":" + blockID
	seq := append(m.history[key], val)
	if len(seq) > widgetMaxHistory {
		seq = seq[len(seq)-widgetMaxHistory:]
	}
	m.history[key] = seq
	out := make([]float64, len(seq))
	copy(out, seq)
	return out
}

func (m *WidgetsManager) getOrCreateCache(cfg WidgetConfig) *ondemand.Cache[WidgetData] {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.caches[cfg.ID]; ok {
		return c
	}
	cfgCopy := cfg
	c := ondemand.NewCache[WidgetData](time.Duration(cfg.RefreshSec)*time.Second, func() (WidgetData, error) {
		data, _ := m.collectWidget(cfgCopy, true)
		return data, nil
	})
	m.caches[cfg.ID] = c
	return c
}

func (m *WidgetsManager) GetAllData() (map[string]WidgetData, error) {
	m.mu.Lock()
	if err := m.ensureLoadedLocked(); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	snapshot := make([]WidgetConfig, len(m.widgets))
	copy(snapshot, m.widgets)
	m.mu.Unlock()

	results := make(map[string]WidgetData, len(snapshot))
	if len(snapshot) == 0 {
		return results, nil
	}

	var resMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, widgetConcurrency)

	for _, w := range snapshot {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			c := m.getOrCreateCache(w)
			d, err := c.Get()
			if err != nil {
				d = WidgetData{
					ID:        w.ID,
					Status:    "error",
					Error:     err.Error(),
					UpdatedAt: time.Now().Unix(),
				}
			}
			resMu.Lock()
			results[w.ID] = d
			resMu.Unlock()
		}()
	}
	wg.Wait()
	return results, nil
}

func (m *WidgetsManager) TestWidget(req WidgetTestRequest) (WidgetTestResponse, error) {
	cfg := req.WidgetConfig
	if cfg.Token == "" && req.ExistingID != "" && cfg.AuthType != "none" {
		m.mu.Lock()
		_ = m.ensureLoadedLocked()
		for _, w := range m.widgets {
			if w.ID == req.ExistingID {
				cfg.Token = w.Token
				break
			}
		}
		m.mu.Unlock()
	}
	if err := normalizeWidgetConfig(&cfg, false); err != nil {
		return WidgetTestResponse{}, err
	}
	data, fields := m.collectWidget(cfg, false)
	return WidgetTestResponse{Data: data, Fields: fields}, nil
}

func (m *WidgetsManager) collectWidget(cfg WidgetConfig, saveHist bool) (WidgetData, []string) {
	now := time.Now().Unix()
	switch cfg.Type {
	case "system":
		return m.collectSystem(cfg, now, saveHist), []string{
			"cpu_percent", "cpu_temp", "cpu_cores",
			"ram_percent", "ram_used_gb", "ram_total_gb",
			"disk_percent", "disk_used_gb", "disk_total_gb",
		}
	case "host":
		return m.collectHost(cfg, now), []string{"status", "latency_ms", "http_status"}
	case "custom_api":
		return m.collectCustomAPI(cfg, now, saveHist)
	case "docker":
		return m.collectDocker(cfg, now, saveHist), []string{"status", "cpu", "ram_percent", "ram_mb", "uptime"}
	default:
		return WidgetData{ID: cfg.ID, Status: "error", Error: "unsupported type", UpdatedAt: now}, nil
	}
}

func asFloat(v interface{}) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	default:
		return 0
	}
}

func (m *WidgetsManager) collectSystem(cfg WidgetConfig, now int64, saveHist bool) WidgetData {
	vals := map[string]interface{}{
		"cpu_percent":   float64(0),
		"cpu_temp":      float64(0),
		"cpu_cores":     float64(0),
		"ram_percent":   float64(0),
		"ram_used_gb":   float64(0),
		"ram_total_gb":  float64(0),
		"disk_percent":  float64(0),
		"disk_used_gb":  float64(0),
		"disk_total_gb": float64(0),
	}

	if MyService != nil {
		snap := Utilization.GetSnapshot()
		if cpuMap, ok := snap["cpu"].(map[string]interface{}); ok {
			vals["cpu_percent"] = asFloat(cpuMap["percent"])
			vals["cpu_temp"] = asFloat(cpuMap["temperature"])
			vals["cpu_cores"] = asFloat(cpuMap["num"])
		}
		if memMap, ok := snap["mem"].(map[string]interface{}); ok {
			vals["ram_percent"] = asFloat(memMap["usedPercent"])
			vals["ram_used_gb"] = asFloat(memMap["used"]) / (1024 * 1024 * 1024)
			vals["ram_total_gb"] = asFloat(memMap["total"]) / (1024 * 1024 * 1024)
		}
		if d := MyService.System().GetDiskInfo(); d != nil {
			vals["disk_percent"] = d.UsedPercent
			vals["disk_used_gb"] = float64(d.Used) / (1024 * 1024 * 1024)
			vals["disk_total_gb"] = float64(d.Total) / (1024 * 1024 * 1024)
		}
	}

	blocks := m.buildBlocksFromMap(cfg, vals, saveHist)
	return WidgetData{
		ID:        cfg.ID,
		Status:    overallStatus(blocks),
		UpdatedAt: now,
		Blocks:    blocks,
	}
}

func evalSeverity(b WidgetBlock, num *float64, strVal string) string {
	low := strings.ToLower(strings.TrimSpace(strVal))
	if low == "offline" || low == "stopped" || low == "exited" || low == "dead" || low == "error" || low == "down" {
		return "crit"
	}
	if num != nil {
		if b.CritAbove != nil && *num >= *b.CritAbove {
			return "crit"
		}
		if b.WarnAbove != nil && *num >= *b.WarnAbove {
			return "warn"
		}
		return "ok"
	}
	if low == "online" || low == "running" || low == "ok" || low == "healthy" || low == "up" {
		return "ok"
	}
	return "muted"
}

func overallStatus(blocks []WidgetBlockValue) string {
	status := "ok"
	for _, b := range blocks {
		if b.Severity == "crit" {
			return "error"
		}
		if b.Severity == "warn" {
			status = "warn"
		}
	}
	return status
}

func formatFloat(v float64) string {
	if math.Abs(v-math.Round(v)) < 0.05 {
		return strconv.FormatInt(int64(math.Round(v)), 10)
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func (m *WidgetsManager) buildBlocksFromMap(cfg WidgetConfig, vals map[string]interface{}, saveHist bool) []WidgetBlockValue {
	out := make([]WidgetBlockValue, 0, len(cfg.Blocks))
	for _, b := range cfg.Blocks {
		bv := WidgetBlockValue{
			ID:       b.ID,
			Type:     b.Type,
			Label:    b.Label,
			Unit:     b.Unit,
			Span:     b.Span,
			Value:    "—",
			Severity: "muted",
		}
		if b.Type == "button" {
			bv.Value = b.Label
			bv.Confirm = b.Confirm
			bv.Severity = "ok"
			out = append(out, bv)
			continue
		}
		if raw, ok := vals[b.Field]; ok {
			switch v := raw.(type) {
			case float64:
				num := v
				bv.Numeric = &num
				bv.Value = formatFloat(v)
				if saveHist && b.Type == "sparkline" {
					bv.History = m.recordHistory(cfg.ID, b.ID, num)
				}
			case int:
				num := float64(v)
				bv.Numeric = &num
				bv.Value = strconv.Itoa(v)
				if saveHist && b.Type == "sparkline" {
					bv.History = m.recordHistory(cfg.ID, b.ID, num)
				}
			case string:
				bv.Value = v
			}
			bv.Severity = evalSeverity(b, bv.Numeric, bv.Value)
		}
		out = append(out, bv)
	}
	return out
}

func (m *WidgetsManager) collectHost(cfg WidgetConfig, now int64) WidgetData {
	start := time.Now()
	vals := map[string]interface{}{
		"status":      "offline",
		"latency_ms":  float64(0),
		"http_status": 0,
	}
	var probeErr error

	if cfg.ProbeMode == "tcp" {
		conn, err := net.DialTimeout("tcp", cfg.Host, widgetTimeout)
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		vals["latency_ms"] = elapsed
		if err != nil {
			probeErr = err
		} else {
			_ = conn.Close()
			vals["status"] = "online"
		}
	} else {
		client := &http.Client{Timeout: widgetTimeout}
		resp, err := client.Get(cfg.URL)
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		vals["latency_ms"] = elapsed
		if err != nil {
			probeErr = err
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			vals["http_status"] = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				vals["status"] = "online"
			} else {
				vals["status"] = "error"
			}
		}
	}

	blocks := m.buildBlocksFromMap(cfg, vals, true)
	data := WidgetData{
		ID:        cfg.ID,
		Status:    overallStatus(blocks),
		UpdatedAt: now,
		Blocks:    blocks,
	}
	if probeErr != nil {
		data.Status = "error"
		data.Error = probeErr.Error()
	}
	return data
}

func (m *WidgetsManager) collectCustomAPI(cfg WidgetConfig, now int64, saveHist bool) (WidgetData, []string) {
	req, err := http.NewRequest(http.MethodGet, cfg.URL, nil)
	if err != nil {
		return WidgetData{ID: cfg.ID, Status: "error", Error: err.Error(), UpdatedAt: now}, nil
	}
	switch cfg.AuthType {
	case "bearer":
		if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
	case "header":
		if cfg.Token != "" {
			req.Header.Set(cfg.AuthHeader, cfg.Token)
		}
	}

	client := &http.Client{Timeout: widgetTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return WidgetData{ID: cfg.ID, Status: "error", Error: err.Error(), UpdatedAt: now}, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return WidgetData{
			ID:        cfg.ID,
			Status:    "error",
			Error:     fmt.Sprintf("HTTP %d", resp.StatusCode),
			UpdatedAt: now,
		}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, widgetMaxBytes))
	if err != nil {
		return WidgetData{ID: cfg.ID, Status: "error", Error: err.Error(), UpdatedAt: now}, nil
	}
	if !gjson.ValidBytes(body) {
		return WidgetData{ID: cfg.ID, Status: "error", Error: "invalid JSON response", UpdatedAt: now}, nil
	}

	fields := collectJSONPaths(body, widgetMaxFields)
	blocks := make([]WidgetBlockValue, 0, len(cfg.Blocks))
	for _, b := range cfg.Blocks {
		bv := WidgetBlockValue{
			ID:       b.ID,
			Type:     b.Type,
			Label:    b.Label,
			Unit:     b.Unit,
			Span:     b.Span,
			Value:    "—",
			Severity: "muted",
		}
		if b.Type == "button" {
			bv.Value = b.Label
			bv.Confirm = b.Confirm
			bv.Severity = "ok"
			blocks = append(blocks, bv)
			continue
		}
		if b.Type == "list" || b.Type == "carousel" {
			var res gjson.Result
			if b.Field == "" || b.Field == "." {
				res = gjson.ParseBytes(body)
			} else {
				res = gjson.GetBytes(body, b.Field)
			}
			limit := b.Limit
			if limit <= 0 {
				limit = 5
			}
			items := make([]WidgetListItem, 0, limit)
			worstSev := "ok"
			if res.IsArray() {
				res.ForEach(func(_, el gjson.Result) bool {
					if len(items) >= limit {
						return false
					}
					item := WidgetListItem{
						Label:    extractItemString(el, b.LabelField),
						Value:    extractItemString(el, b.ValueField),
						Sub:      extractItemString(el, b.SubField),
						Severity: "muted",
					}
					if item.Label == "" {
						item.Label = el.String()
					}
					item.Severity = evalSeverity(b, nil, item.Value)
					if item.Severity == "crit" {
						worstSev = "crit"
					} else if item.Severity == "warn" && worstSev != "crit" {
						worstSev = "warn"
					}
					items = append(items, item)
					return true
				})
			}
			bv.Items = items
			bv.Value = strconv.Itoa(len(items))
			bv.Severity = worstSev
			blocks = append(blocks, bv)
			continue
		}
		if b.Field != "" {
			res := gjson.GetBytes(body, b.Field)
			if res.Exists() {
				switch res.Type {
				case gjson.Number:
					num := res.Float()
					bv.Numeric = &num
					bv.Value = formatFloat(num)
					if saveHist && b.Type == "sparkline" {
						bv.History = m.recordHistory(cfg.ID, b.ID, num)
					}
				case gjson.True, gjson.False:
					if res.Bool() {
						bv.Value = "online"
					} else {
						bv.Value = "offline"
					}
				default:
					bv.Value = res.String()
				}
				bv.Severity = evalSeverity(b, bv.Numeric, bv.Value)
			}
		}
		blocks = append(blocks, bv)
	}

	return WidgetData{
		ID:        cfg.ID,
		Status:    overallStatus(blocks),
		UpdatedAt: now,
		Blocks:    blocks,
	}, fields
}

func collectJSONPaths(body []byte, limit int) []string {
	var paths []string
	var walk func(prefix string, r gjson.Result, depth int)
	walk = func(prefix string, r gjson.Result, depth int) {
		if len(paths) >= limit || depth > 3 {
			return
		}
		if r.IsObject() {
			r.ForEach(func(k, v gjson.Result) bool {
				if len(paths) >= limit {
					return false
				}
				p := k.String()
				if prefix != "" {
					p = prefix + "." + p
				}
				if v.IsObject() {
					walk(p, v, depth+1)
				} else if v.IsArray() {
					paths = append(paths, p)
				} else {
					paths = append(paths, p)
				}
				return true
			})
		}
	}
	walk("", gjson.ParseBytes(body), 0)
	sort.Strings(paths)
	return paths
}

func dockerHTTPClient() *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", dockerSocketPath)
		},
	}
	return &http.Client{Transport: tr, Timeout: widgetTimeout}
}

func formatUptime(startedAt string) string {
	t, err := time.Parse(time.RFC3339Nano, startedAt)
	if err != nil || t.IsZero() {
		return "—"
	}
	d := time.Since(t)
	if d < 0 {
		return "—"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func (m *WidgetsManager) ListDockerContainers() ([]DockerContainerInfo, error) {
	client := dockerHTTPClient()
	resp, err := client.Get("http://docker/containers/json?all=1")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker list HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, widgetMaxBytes))
	if err != nil {
		return nil, err
	}
	var out []DockerContainerInfo
	gjson.ParseBytes(body).ForEach(func(_, c gjson.Result) bool {
		name := strings.TrimPrefix(c.Get("Names.0").String(), "/")
		if name == "" {
			return true
		}
		out = append(out, DockerContainerInfo{
			Name:    name,
			Project: c.Get(`Labels.com\.docker\.compose\.project`).String(),
			State:   c.Get("State").String(),
			Image:   c.Get("Image").String(),
		})
		return true
	})
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (m *WidgetsManager) resolveDockerContainer(target string) string {
	target = strings.TrimPrefix(strings.TrimSpace(target), "/")
	if target == "" {
		return target
	}
	list, err := m.ListDockerContainers()
	if err != nil {
		return target
	}
	lower := strings.ToLower(target)
	for _, c := range list {
		if strings.ToLower(c.Name) == lower {
			return c.Name
		}
	}
	for _, c := range list {
		if c.Project != "" && strings.ToLower(c.Project) == lower {
			return c.Name
		}
	}
	for _, c := range list {
		if strings.HasPrefix(strings.ToLower(c.Name), lower) {
			return c.Name
		}
	}
	return target
}

func computeDockerRAMUsage(statsBody []byte) (usedBytes, limitBytes float64) {
	usage := gjson.GetBytes(statsBody, "memory_stats.usage").Float()
	limitBytes = gjson.GetBytes(statsBody, "memory_stats.limit").Float()
	cache := gjson.GetBytes(statsBody, "memory_stats.stats.inactive_file").Float()
	if cache == 0 {
		cache = gjson.GetBytes(statsBody, "memory_stats.stats.cache").Float()
	}
	if cache == 0 {
		cache = gjson.GetBytes(statsBody, "memory_stats.stats.total_inactive_file").Float()
	}
	usedBytes = usage - cache
	if usedBytes < 0 {
		usedBytes = 0
	}
	return usedBytes, limitBytes
}

func computeDockerCPUPercent(cpuTotal, sysTotal, preCPU, preSys, onlineCPUs float64) float64 {
	if onlineCPUs <= 0 {
		onlineCPUs = 1
	}
	cpuDelta := cpuTotal - preCPU
	sysDelta := sysTotal - preSys
	if cpuDelta <= 0 || sysDelta <= 0 {
		return 0
	}
	pct := (cpuDelta / sysDelta) * onlineCPUs * 100.0
	if pct > 100 {
		pct = 100
	}
	return pct
}

func (m *WidgetsManager) collectDocker(cfg WidgetConfig, now int64, saveHist bool) WidgetData {
	client := dockerHTTPClient()
	resolved := m.resolveDockerContainer(cfg.Container)
	escaped := url.PathEscape(resolved)

	inspectResp, err := client.Get("http://docker/containers/" + escaped + "/json")
	if err != nil {
		return WidgetData{ID: cfg.ID, Status: "error", Error: err.Error(), UpdatedAt: now}
	}
	defer inspectResp.Body.Close()
	if inspectResp.StatusCode == http.StatusNotFound {
		return WidgetData{ID: cfg.ID, Status: "error", Error: "container not found: " + resolved, UpdatedAt: now}
	}
	if inspectResp.StatusCode != http.StatusOK {
		return WidgetData{ID: cfg.ID, Status: "error", Error: fmt.Sprintf("docker HTTP %d", inspectResp.StatusCode), UpdatedAt: now}
	}
	inspectBody, err := io.ReadAll(io.LimitReader(inspectResp.Body, widgetMaxBytes))
	if err != nil {
		return WidgetData{ID: cfg.ID, Status: "error", Error: err.Error(), UpdatedAt: now}
	}

	state := gjson.GetBytes(inspectBody, "State.Status").String()
	if state == "" {
		state = "unknown"
	}
	vals := map[string]interface{}{
		"status":      state,
		"cpu":         float64(0),
		"ram_percent": float64(0),
		"ram_mb":      float64(0),
		"uptime":      "—",
	}

	if state == "running" {
		vals["uptime"] = formatUptime(gjson.GetBytes(inspectBody, "State.StartedAt").String())
		statsResp, err := client.Get("http://docker/containers/" + escaped + "/stats?stream=false")
		if err == nil {
			defer statsResp.Body.Close()
			if statsResp.StatusCode == http.StatusOK {
				statsBody, err := io.ReadAll(io.LimitReader(statsResp.Body, widgetMaxBytes))
				if err == nil {
					cpuTotal := gjson.GetBytes(statsBody, "cpu_stats.cpu_usage.total_usage").Float()
					preCPU := gjson.GetBytes(statsBody, "precpu_stats.cpu_usage.total_usage").Float()
					sysTotal := gjson.GetBytes(statsBody, "cpu_stats.system_cpu_usage").Float()
					preSys := gjson.GetBytes(statsBody, "precpu_stats.system_cpu_usage").Float()
					onlineCPUs := gjson.GetBytes(statsBody, "cpu_stats.online_cpus").Float()
					if onlineCPUs <= 0 {
						onlineCPUs = float64(len(gjson.GetBytes(statsBody, "cpu_stats.cpu_usage.percpu_usage").Array()))
					}

					// Fallback to previous stored sample when Docker omits precpu_stats.
					if preSys <= 0 || sysTotal <= preSys {
						m.mu.RLock()
						prev, hasPrev := m.prevCPU[resolved]
						m.mu.RUnlock()
						if hasPrev {
							preCPU = prev.cpuTotal
							preSys = prev.sysTotal
						}
					}
					m.mu.Lock()
					m.prevCPU[resolved] = dockerCPUSample{cpuTotal: cpuTotal, sysTotal: sysTotal}
					m.mu.Unlock()

					vals["cpu"] = computeDockerCPUPercent(cpuTotal, sysTotal, preCPU, preSys, onlineCPUs)

					memUsed, memLimit := computeDockerRAMUsage(statsBody)
					vals["ram_mb"] = memUsed / (1024 * 1024)
					if memLimit > 0 {
						vals["ram_percent"] = (memUsed / memLimit) * 100.0
					}
				}
			}
		}
	}

	blocks := m.buildBlocksFromMap(cfg, vals, saveHist)
	return WidgetData{
		ID:        cfg.ID,
		Status:    overallStatus(blocks),
		UpdatedAt: now,
		Blocks:    blocks,
	}
}

func extractItemString(el gjson.Result, field string) string {
	if field == "" {
		return ""
	}
	r := el.Get(field)
	if !r.Exists() {
		return ""
	}
	return r.String()
}

func (m *WidgetsManager) RunAction(widgetID, blockID string) (string, error) {
	m.mu.Lock()
	if err := m.ensureLoadedLocked(); err != nil {
		m.mu.Unlock()
		return "", err
	}
	var cfg *WidgetConfig
	for i := range m.widgets {
		if m.widgets[i].ID == widgetID {
			c := m.widgets[i]
			cfg = &c
			break
		}
	}
	if cfg == nil {
		m.mu.Unlock()
		return "", ErrWidgetNotFound
	}
	var block *WidgetBlock
	for i := range cfg.Blocks {
		if cfg.Blocks[i].ID == blockID {
			b := cfg.Blocks[i]
			block = &b
			break
		}
	}
	cache := m.caches[widgetID]
	m.mu.Unlock()

	if block == nil || block.Type != "button" {
		return "", fmt.Errorf("%w: action block not found", ErrWidgetInvalid)
	}

	if cfg.Type == "docker" {
		action := block.DockerAction
		if action != "restart" && action != "start" && action != "stop" {
			action = "restart"
		}
		client := dockerHTTPClient()
		client.Timeout = 10 * time.Second
		escaped := url.PathEscape(m.resolveDockerContainer(cfg.Container))
		resp, err := client.Post("http://docker/containers/"+escaped+"/"+action, "application/json", nil)
		if err != nil {
			return "", err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			return "", fmt.Errorf("docker %s failed: HTTP %d", action, resp.StatusCode)
		}
		if cache != nil {
			cache.Invalidate()
		}
		return "ok", nil
	}

	if cfg.Type == "custom_api" {
		if !isValidHTTPURL(block.ActionURL) {
			return "", fmt.Errorf("%w: invalid action_url", ErrWidgetInvalid)
		}
		method := block.ActionMethod
		if method != http.MethodPost && method != http.MethodPut && method != http.MethodDelete {
			method = http.MethodPost
		}
		var bodyReader io.Reader
		if strings.TrimSpace(block.ActionBody) != "" {
			bodyReader = strings.NewReader(block.ActionBody)
		}
		req, err := http.NewRequest(method, block.ActionURL, bodyReader)
		if err != nil {
			return "", err
		}
		if bodyReader != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		switch cfg.AuthType {
		case "bearer":
			if cfg.Token != "" {
				req.Header.Set("Authorization", "Bearer "+cfg.Token)
			}
		case "header":
			if cfg.Token != "" {
				req.Header.Set(cfg.AuthHeader, cfg.Token)
			}
		}
		client := &http.Client{Timeout: 8 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			return "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if cache != nil {
			cache.Invalidate()
		}
		return fmt.Sprintf("HTTP %d", resp.StatusCode), nil
	}

	return "", fmt.Errorf("%w: actions not supported for widget type %s", ErrWidgetInvalid, cfg.Type)
}
