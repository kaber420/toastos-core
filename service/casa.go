package service

import (
	json2 "encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/config"
	"github.com/IceWhaleTech/CasaOS/pkg/ondemand"
	"github.com/tidwall/gjson"
)

var versionCache = ondemand.NewCache[model.Version](20*time.Minute, fetchCasaosVersion)

type CasaService interface {
	GetCasaosVersion() model.Version
	GetNews() []NewsItem
	GetRecommendedApps() RecommendedAppsFeed
}

type casaService struct{}

/**
 * @description: get remote version from configured VersionUrl
 * @return {model.Version}
 */
func (o *casaService) GetCasaosVersion() model.Version {
	version, err := versionCache.Get()
	if err != nil {
		return model.Version{}
	}
	return version
}

func fetchCasaosVersion() (model.Version, error) {
	versionURL := strings.TrimSpace(config.ServerInfo.VersionUrl)
	if versionURL == "" {
		if baseURL := strings.TrimSpace(config.ServerInfo.UpdateBaseUrl); baseURL != "" {
			versionURL = strings.TrimRight(baseURL, "/") + "/version.json"
		}
	}
	if versionURL == "" {
		return model.Version{}, errors.New("version url not configured")
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(versionURL)
	if err != nil {
		return model.Version{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return model.Version{}, fmt.Errorf("unexpected version status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return model.Version{}, err
	}

	var version model.Version
	parseVersionPayload(string(body), &version)
	if len(version.Version) == 0 {
		return model.Version{}, errors.New("empty version payload")
	}

	return version, nil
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
