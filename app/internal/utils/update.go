package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

const (
	latestReleaseAPIURL = "https://api.github.com/repos/nxvr443/Aetheria/releases/latest"
	updateHTTPTimeout   = 10 * time.Second
)

type UpdateChecker struct {
	CurrentVersion string
	Platform       string
	Architecture   string
	Channel        string
	Side           string
	apiURL         string
	httpClient     *http.Client
}

func NewServerUpdateChecker(currentVersion, platform, architecture, channel string) *UpdateChecker {
	return &UpdateChecker{
		CurrentVersion: currentVersion,
		Platform:       platform,
		Architecture:   architecture,
		Channel:        channel,
		Side:           "server",
		apiURL:         latestReleaseAPIURL,
		httpClient: &http.Client{
			Timeout: updateHTTPTimeout,
		},
	}
}

func NewClientUpdateChecker(currentVersion, platform, architecture, channel string, hyClient client.Client) *UpdateChecker {
	tr := &http.Transport{
		DisableKeepAlives: true,
	}
	if hyClient != nil {
		tr.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			return hyClient.TCP(addr)
		}
	}
	return &UpdateChecker{
		CurrentVersion: currentVersion,
		Platform:       platform,
		Architecture:   architecture,
		Channel:        channel,
		Side:           "client",
		apiURL:         latestReleaseAPIURL,
		httpClient: &http.Client{
			Timeout:   updateHTTPTimeout,
			Transport: tr,
		},
	}
}

type UpdateResponse struct {
	HasUpdate     bool   `json:"update"`
	LatestVersion string `json:"lver"`
	URL           string `json:"url"`
	Urgent        bool   `json:"urgent"`
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
	Draft   bool   `json:"draft"`
	Pre     bool   `json:"prerelease"`
}

func (uc *UpdateChecker) Check() (*UpdateResponse, error) {
	url := uc.apiURL
	if url == "" {
		url = latestReleaseAPIURL
	}
	hc := uc.httpClient
	if hc == nil {
		hc = &http.Client{Timeout: updateHTTPTimeout}
	}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", fmt.Sprintf("Aetheria/%s", strings.TrimSpace(uc.CurrentVersion)))

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("update check HTTP %d", resp.StatusCode)
	}

	var rel githubRelease
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	if rel.Draft || rel.Pre || strings.TrimSpace(rel.TagName) == "" {
		return &UpdateResponse{HasUpdate: false}, nil
	}

	if isNewerVersion(rel.TagName, uc.CurrentVersion) {
		return &UpdateResponse{
			HasUpdate:     true,
			LatestVersion: rel.TagName,
			URL:           rel.HTMLURL,
			Urgent:        false,
		}, nil
	}
	return &UpdateResponse{HasUpdate: false}, nil
}

func parseSemverParts(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if v == "" {
		return nil, false
	}
	if idx := strings.IndexAny(v, "-+"); idx != -1 {
		v = v[:idx]
	}
	rawParts := strings.Split(v, ".")
	parts := make([]int, 0, len(rawParts))
	for _, p := range rawParts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
	}
	return parts, len(parts) > 0
}

func isNewerVersion(candidate, current string) bool {
	a, okA := parseSemverParts(candidate)
	b, okB := parseSemverParts(current)
	if !okA || !okB {
		return false
	}
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}
