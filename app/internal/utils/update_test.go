package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		candidate string
		current   string
		want      bool
	}{
		{"v2.2.2", "v2.2.1", true},
		{"v2.3.0", "v2.2.9", true},
		{"v2.2.1", "v2.2.1", false},
		{"v2.2.0", "v2.2.1", false},
		{"v2.2.1", "v2.2.2-dev", false},
		{"v2.2.2", "2.2.1", true},
		{"invalid", "v2.2.1", false},
		{"v2.2.2", "dev", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.candidate, tc.current); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.candidate, tc.current, got, tc.want)
		}
	}
}

func TestUpdateCheckerCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v2.3.0",
			HTMLURL: "https://github.com/nxvr443/Aetheria/releases/tag/v2.3.0",
		})
	}))
	defer srv.Close()

	uc := &UpdateChecker{
		CurrentVersion: "v2.2.1",
		apiURL:         srv.URL,
		httpClient:     srv.Client(),
	}
	resp, err := uc.Check()
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if !resp.HasUpdate || resp.LatestVersion != "v2.3.0" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	uc.CurrentVersion = "v2.3.0"
	resp, err = uc.Check()
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if resp.HasUpdate {
		t.Fatalf("expected no update, got %+v", resp)
	}
}
