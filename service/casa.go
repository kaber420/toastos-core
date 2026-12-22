package service

import (
	json2 "encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/config"
	"github.com/tidwall/gjson"
)

type CasaService interface {
	GetCasaosVersion() model.Version
	GetNews() []NewsItem
}

type casaService struct{}

/**
 * @description: get remote version from configured VersionUrl
 * @return {model.Version}
 */
func (o *casaService) GetCasaosVersion() model.Version {
	versionURL := strings.TrimSpace(config.ServerInfo.VersionUrl)
	if versionURL == "" {
		if baseURL := strings.TrimSpace(config.ServerInfo.UpdateBaseUrl); baseURL != "" {
			versionURL = strings.TrimRight(baseURL, "/") + "/version.json"
		}
	}
	if versionURL == "" {
		return model.Version{}
	}

	keyName := "casa_version"
	var version model.Version
	if result, ok := Cache.Get(keyName); ok {
		if dataStr, ok := result.(string); ok {
			parseVersionPayload(dataStr, &version)
			return version
		}
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(versionURL)
	if err != nil {
		return model.Version{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return model.Version{}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return model.Version{}
	}
	payload := string(body)
	parseVersionPayload(payload, &version)

	if len(version.Version) > 0 {
		Cache.Set(keyName, payload, time.Minute*20)
	}

	return version
}

func parseVersionPayload(payload string, version *model.Version) {
	if data := gjson.Get(payload, "data"); data.Exists() && data.IsObject() {
		_ = json2.Unmarshal([]byte(data.String()), version)
		return
	}
	_ = json2.Unmarshal([]byte(payload), version)
}

func NewCasaService() CasaService {
	return &casaService{}
}
