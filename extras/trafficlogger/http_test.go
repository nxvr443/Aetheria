package trafficlogger

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/quic-go"
)

type stubUserManager struct {
	users map[string]string
}

func (s *stubUserManager) ListUsers() []UserInfo {
	out := make([]UserInfo, 0, len(s.users))
	for id := range s.users {
		out = append(out, UserInfo{ID: id})
	}
	return out
}

func (s *stubUserManager) UpsertUser(id, password string) error {
	s.users[id] = password
	return nil
}

func (s *stubUserManager) DeleteUser(id string) bool {
	if _, ok := s.users[id]; !ok {
		return false
	}
	delete(s.users, id)
	return true
}

func TestControlAPIAuthAndHealth(t *testing.T) {
	tss := NewTrafficStatsServer("top-secret")
	tss.SetHealthProvider(func() HealthInfo {
		return HealthInfo{Status: "ok", Version: "v2.1.0-dev", Obfs: "webrtc", Strict: true}
	})

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth header, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Authorization", "top-secret")
	rec = httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid auth, got %d", rec.Code)
	}
	var info HealthInfo
	if err := json.NewDecoder(rec.Body).Decode(&info); err != nil {
		t.Fatalf("failed to decode health response: %v", err)
	}
	if info.Status != "ok" || info.Obfs != "webrtc" || !info.Strict {
		t.Fatalf("unexpected health payload: %+v", info)
	}
}

func TestControlAPIUsersCRUDAndKick(t *testing.T) {
	tss := NewTrafficStatsServer("api-secret")
	mgr := &stubUserManager{users: make(map[string]string)}
	tss.SetUserManager(mgr)

	// Upsert user
	body := bytes.NewBufferString(`{"id":"alice","password":"pw1"}`)
	req := httptest.NewRequest(http.MethodPost, "/users", body)
	req.Header.Set("Authorization", "api-secret")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /users failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// List users (must not leak password)
	req = httptest.NewRequest(http.MethodGet, "/users", nil)
	req.Header.Set("Authorization", "api-secret")
	rec = httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /users failed: %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("pw1")) {
		t.Fatal("GET /users leaked raw password")
	}

	// Delete user and ensure session gets kicked on next LogTraffic
	req = httptest.NewRequest(http.MethodDelete, "/users/alice", nil)
	req.Header.Set("Authorization", "api-secret")
	rec = httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /users/alice failed: %d", rec.Code)
	}
	if ok := tss.LogTraffic("alice", 10, 20); ok {
		t.Fatal("expected deleted user to be kicked on next LogTraffic")
	}

	// Deleting missing user returns 404
	req = httptest.NewRequest(http.MethodDelete, "/users/alice", nil)
	req.Header.Set("Authorization", "api-secret")
	rec = httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing user, got %d", rec.Code)
	}
}

type fakeHyStream struct {
	server.HyStream
}

func (fakeHyStream) StreamID() quic.StreamID { return 4 }

func TestDumpStreamsHideReqAddr(t *testing.T) {
	tss := NewTrafficStatsServer("api-secret")
	stats := &server.StreamStats{
		AuthID:      "alice",
		ConnID:      1,
		InitialTime: time.Now(),
	}
	stats.ReqAddr.Store("private.example.com:443")
	stats.HookedReqAddr.Store("203.0.113.10:443")
	tss.TraceStream(fakeHyStream{}, stats)
	tss.SetHideReqAddr(true)

	// JSON output must redact req_addr and hooked_req_addr
	req := httptest.NewRequest(http.MethodGet, "/dump/streams", nil)
	req.Header.Set("Authorization", "api-secret")
	rec := httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dump/streams JSON failed: %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("private.example.com")) || bytes.Contains(rec.Body.Bytes(), []byte("203.0.113.10")) {
		t.Fatalf("expected targets to be redacted in JSON output: %s", rec.Body.String())
	}

	// text/plain output must redact as well
	req = httptest.NewRequest(http.MethodGet, "/dump/streams", nil)
	req.Header.Set("Authorization", "api-secret")
	req.Header.Set("Accept", "text/plain")
	rec = httptest.NewRecorder()
	tss.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dump/streams text failed: %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("private.example.com")) || bytes.Contains(rec.Body.Bytes(), []byte("203.0.113.10")) {
		t.Fatalf("expected targets to be redacted in text output: %s", rec.Body.String())
	}
}
