package trafficlogger

import (
	"cmp"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	indexHTML = `<!DOCTYPE html><html lang="en"><head> <meta charset="UTF-8"> <meta name="viewport" content="width=device-width, initial-scale=1.0"> <title>Hysteria Traffic Stats API Server</title> <style>body{font-family: Arial, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; padding: 0; background-color: #f4f4f4;}.container{padding: 20px; background-color: #fff; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1); border-radius: 5px;}</style></head><body> <div class="container"> <p>This is a Hysteria Traffic Stats API server.</p><p>Check the documentation for usage.</p></div></body></html>`
)

// UserInfo represents public metadata for a dynamically managed user.
// Raw passwords are never returned over the API.
type UserInfo struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at,omitempty"`
}

// UserManager provides runtime user CRUD operations for the HTTP Control API.
type UserManager interface {
	ListUsers() []UserInfo
	UpsertUser(id, password string) error
	DeleteUser(id string) bool
}

// HealthInfo summarizes node runtime state for GET /health.
type HealthInfo struct {
	Status      string `json:"status"`
	Version     string `json:"version,omitempty"`
	Obfs        string `json:"obfs,omitempty"`
	Strict      bool   `json:"strict"`
	HideReqAddr bool   `json:"hide_req_addr"`
	UptimeSec   int64  `json:"uptime_sec"`
}

// TrafficStatsServer implements both server.TrafficLogger and http.Handler
// to provide a simple HTTP API for traffic stats and optional node control.
type TrafficStatsServer interface {
	server.TrafficLogger
	http.Handler
	SetUserManager(mgr UserManager)
	SetHealthProvider(fn func() HealthInfo)
	SetHideReqAddr(hide bool)
}

type TrafficHistoryPoint struct {
	Timestamp int64  `json:"t"`        // Unix timestamp (seconds)
	RxSpeed   uint64 `json:"rx_speed"` // bytes/sec
	TxSpeed   uint64 `json:"tx_speed"` // bytes/sec
	RxBytes   uint64 `json:"rx_bytes"` // bytes in interval
	TxBytes   uint64 `json:"tx_bytes"` // bytes in interval
}

func NewTrafficStatsServer(secret string) TrafficStatsServer {
	s := &trafficStatsServerImpl{
		StatsMap:     make(map[string]*trafficStatsEntry),
		KickMap:      make(map[string]struct{}),
		OnlineMap:    make(map[string]int),
		StreamMap:    make(map[server.HyStream]*server.StreamStats),
		Secret:       secret,
		HistoryLive:  make([]TrafficHistoryPoint, 0, 720),
		HistoryDay:   make([]TrafficHistoryPoint, 0, 1440),
		LastDayReset: time.Now(),
		StartedAt:    time.Now(),
	}
	go s.samplerLoop()
	return s
}

type trafficStatsServerImpl struct {
	Mutex     sync.RWMutex
	StatsMap  map[string]*trafficStatsEntry
	OnlineMap map[string]int
	StreamMap map[server.HyStream]*server.StreamStats
	KickMap   map[string]struct{}
	Secret    string

	// Continuous Traffic Counters & History
	CumulativeRx uint64
	CumulativeTx uint64
	HistoryLive  []TrafficHistoryPoint // 5s resolution, max 720 points (1 hour)
	HistoryDay   []TrafficHistoryPoint // 60s resolution, max 1440 points (24 hours)
	PeakRxSpeed  uint64
	PeakTxSpeed  uint64
	TodayRxBytes uint64
	TodayTxBytes uint64
	LastDayReset time.Time

	StartedAt      time.Time
	UserManager    UserManager
	HealthProvider func() HealthInfo
	HideReqAddr    bool
}

func (s *trafficStatsServerImpl) SetUserManager(mgr UserManager) {
	s.Mutex.Lock()
	s.UserManager = mgr
	s.Mutex.Unlock()
}

func (s *trafficStatsServerImpl) SetHealthProvider(fn func() HealthInfo) {
	s.Mutex.Lock()
	s.HealthProvider = fn
	s.Mutex.Unlock()
}

func (s *trafficStatsServerImpl) SetHideReqAddr(hide bool) {
	s.Mutex.Lock()
	s.HideReqAddr = hide
	s.Mutex.Unlock()
}

func (s *trafficStatsServerImpl) isHideReqAddr() bool {
	s.Mutex.RLock()
	defer s.Mutex.RUnlock()
	return s.HideReqAddr
}

type trafficStatsEntry struct {
	Tx uint64 `json:"tx"`
	Rx uint64 `json:"rx"`
}

func (s *trafficStatsServerImpl) LogTraffic(id string, tx, rx uint64) (ok bool) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	_, ok = s.KickMap[id]
	if ok {
		delete(s.KickMap, id)
		return false
	}

	entry, ok := s.StatsMap[id]
	if !ok {
		entry = &trafficStatsEntry{}
		s.StatsMap[id] = entry
	}
	entry.Tx += tx
	entry.Rx += rx

	s.CumulativeTx += tx
	s.CumulativeRx += rx

	return true
}

// LogOnlineState updates the online state to the online map.
func (s *trafficStatsServerImpl) LogOnlineState(id string, online bool) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	if online {
		s.OnlineMap[id]++
	} else {
		s.OnlineMap[id]--
		if s.OnlineMap[id] <= 0 {
			delete(s.OnlineMap, id)
		}
	}
}

func (s *trafficStatsServerImpl) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	s.StreamMap[stream] = stats
}

func (s *trafficStatsServerImpl) UntraceStream(stream server.HyStream) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	delete(s.StreamMap, stream)
}

func (s *trafficStatsServerImpl) samplerLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	var prevRx, prevTx uint64
	var minuteAccumRx, minuteAccumTx uint64
	minuteCounter := 0

	s.Mutex.RLock()
	prevRx = s.CumulativeRx
	prevTx = s.CumulativeTx
	s.Mutex.RUnlock()

	for range ticker.C {
		now := time.Now()
		s.Mutex.Lock()

		curRx := s.CumulativeRx
		curTx := s.CumulativeTx

		var deltaRx, deltaTx uint64
		if curRx >= prevRx {
			deltaRx = curRx - prevRx
		}
		if curTx >= prevTx {
			deltaTx = curTx - prevTx
		}
		prevRx = curRx
		prevTx = curTx

		rxSpeed := deltaRx / 5
		txSpeed := deltaTx / 5

		if rxSpeed > s.PeakRxSpeed {
			s.PeakRxSpeed = rxSpeed
		}
		if txSpeed > s.PeakTxSpeed {
			s.PeakTxSpeed = txSpeed
		}

		if s.LastDayReset.IsZero() || now.Day() != s.LastDayReset.Day() {
			s.TodayRxBytes = 0
			s.TodayTxBytes = 0
			s.LastDayReset = now
		}
		s.TodayRxBytes += deltaRx
		s.TodayTxBytes += deltaTx

		minuteAccumRx += deltaRx
		minuteAccumTx += deltaTx

		pointLive := TrafficHistoryPoint{
			Timestamp: now.Unix(),
			RxSpeed:   rxSpeed,
			TxSpeed:   txSpeed,
			RxBytes:   deltaRx,
			TxBytes:   deltaTx,
		}
		if len(s.HistoryLive) >= 720 {
			s.HistoryLive = s.HistoryLive[1:]
		}
		s.HistoryLive = append(s.HistoryLive, pointLive)

		minuteCounter++
		if minuteCounter >= 12 {
			minuteCounter = 0
			pointDay := TrafficHistoryPoint{
				Timestamp: now.Unix(),
				RxSpeed:   minuteAccumRx / 60,
				TxSpeed:   minuteAccumTx / 60,
				RxBytes:   minuteAccumRx,
				TxBytes:   minuteAccumTx,
			}
			minuteAccumRx = 0
			minuteAccumTx = 0

			if len(s.HistoryDay) >= 1440 {
				s.HistoryDay = s.HistoryDay[1:]
			}
			s.HistoryDay = append(s.HistoryDay, pointDay)
		}

		s.Mutex.Unlock()
	}
}

func (s *trafficStatsServerImpl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
		return
	}
	// Strict Authorization Header only (never accept auth in query string to prevent log/history leakage)
	authHeader := r.Header.Get("Authorization")
	if s.Secret == "" || subtle.ConstantTimeCompare([]byte(authHeader), []byte(s.Secret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/traffic" {
		s.getTraffic(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/traffic/history" {
		s.getTrafficHistory(w, r)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/kick" {
		s.kick(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/online" {
		s.getOnline(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/dump/streams" {
		s.getDumpStreams(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		s.getHealth(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/users" {
		s.getUsers(w, r)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/users" {
		s.upsertUser(w, r)
		return
	}
	if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/users/") {
		s.deleteUser(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *trafficStatsServerImpl) getTraffic(w http.ResponseWriter, r *http.Request) {
	bClear, _ := strconv.ParseBool(r.URL.Query().Get("clear"))
	var jb []byte
	var err error
	if bClear {
		s.Mutex.Lock()
		jb, err = json.Marshal(s.StatsMap)
		s.StatsMap = make(map[string]*trafficStatsEntry)
		s.Mutex.Unlock()
	} else {
		s.Mutex.RLock()
		jb, err = json.Marshal(s.StatsMap)
		s.Mutex.RUnlock()
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(jb)
}

type trafficHistoryResponse struct {
	Range       string                `json:"range"`
	Points      []TrafficHistoryPoint `json:"points"`
	PeakRxSpeed uint64                `json:"peak_rx_speed"`
	PeakTxSpeed uint64                `json:"peak_tx_speed"`
	TotalRx     uint64                `json:"total_rx"`
	TotalTx     uint64                `json:"total_tx"`
	TodayRx     uint64                `json:"today_rx"`
	TodayTx     uint64                `json:"today_tx"`
}

func (s *trafficStatsServerImpl) getTrafficHistory(w http.ResponseWriter, r *http.Request) {
	rangeParam := r.URL.Query().Get("range")
	if rangeParam == "" {
		rangeParam = "live"
	}

	s.Mutex.RLock()
	defer s.Mutex.RUnlock()

	var points []TrafficHistoryPoint
	if rangeParam == "24h" {
		points = make([]TrafficHistoryPoint, len(s.HistoryDay))
		copy(points, s.HistoryDay)
	} else {
		points = make([]TrafficHistoryPoint, len(s.HistoryLive))
		copy(points, s.HistoryLive)
	}

	resp := trafficHistoryResponse{
		Range:       rangeParam,
		Points:      points,
		PeakRxSpeed: s.PeakRxSpeed,
		PeakTxSpeed: s.PeakTxSpeed,
		TotalRx:     s.CumulativeRx,
		TotalTx:     s.CumulativeTx,
		TodayRx:     s.TodayRxBytes,
		TodayTx:     s.TodayTxBytes,
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *trafficStatsServerImpl) getOnline(w http.ResponseWriter, r *http.Request) {
	s.Mutex.RLock()
	defer s.Mutex.RUnlock()

	jb, err := json.Marshal(s.OnlineMap)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(jb)
}

type dumpStreamEntry struct {
	State string `json:"state"`

	Auth       string `json:"auth"`
	Connection uint32 `json:"connection"`
	Stream     uint64 `json:"stream"`

	ReqAddr       string `json:"req_addr"`
	HookedReqAddr string `json:"hooked_req_addr"`

	Tx uint64 `json:"tx"`
	Rx uint64 `json:"rx"`

	InitialAt    string `json:"initial_at"`
	LastActiveAt string `json:"last_active_at"`

	// for text/plain output
	initialTime    time.Time
	lastActiveTime time.Time
}

func (e *dumpStreamEntry) fromStreamStats(stream server.HyStream, s *server.StreamStats) {
	e.State = s.State.Load().String()
	e.Auth = s.AuthID
	e.Connection = s.ConnID
	e.Stream = uint64(stream.StreamID())
	e.ReqAddr = s.ReqAddr.Load()
	e.HookedReqAddr = s.HookedReqAddr.Load()
	e.Tx = s.Tx.Load()
	e.Rx = s.Rx.Load()
	e.initialTime = s.InitialTime
	e.lastActiveTime = s.LastActiveTime.Load()
	e.InitialAt = e.initialTime.Format(time.RFC3339Nano)
	e.LastActiveAt = e.lastActiveTime.Format(time.RFC3339Nano)
}

func formatDumpStreamLine(state, auth, connection, stream, reqAddr, hookedReqAddr, tx, rx, lifetime, lastActive string) string {
	return fmt.Sprintf("%-8s %-12s %12s %8s %12s %12s %12s %12s %-16s %s", state, auth, connection, stream, tx, rx, lifetime, lastActive, reqAddr, hookedReqAddr)
}

func (e *dumpStreamEntry) String() string {
	stateText := strings.ToUpper(e.State)
	connectionText := fmt.Sprintf("%08X", e.Connection)
	streamText := strconv.FormatUint(e.Stream, 10)
	reqAddrText := e.ReqAddr
	if reqAddrText == "" {
		reqAddrText = "-"
	}
	hookedReqAddrText := e.HookedReqAddr
	if hookedReqAddrText == "" {
		hookedReqAddrText = "-"
	}
	txText := strconv.FormatUint(e.Tx, 10)
	rxText := strconv.FormatUint(e.Rx, 10)
	lifetime := time.Since(e.initialTime)
	if lifetime < 10*time.Minute {
		lifetime = lifetime.Round(time.Millisecond)
	} else {
		lifetime = lifetime.Round(time.Second)
	}
	lastActive := time.Since(e.lastActiveTime)
	if lastActive < 10*time.Minute {
		lastActive = lastActive.Round(time.Millisecond)
	} else {
		lastActive = lastActive.Round(time.Second)
	}

	return formatDumpStreamLine(stateText, e.Auth, connectionText, streamText, reqAddrText, hookedReqAddrText, txText, rxText, lifetime.String(), lastActive.String())
}

func (s *trafficStatsServerImpl) getDumpStreams(w http.ResponseWriter, r *http.Request) {
	var entries []dumpStreamEntry

	s.Mutex.RLock()
	hideReqAddr := s.HideReqAddr
	entries = make([]dumpStreamEntry, len(s.StreamMap))
	index := 0
	for stream, stats := range s.StreamMap {
		entries[index].fromStreamStats(stream, stats)
		if hideReqAddr {
			entries[index].ReqAddr = "[redacted]"
			entries[index].HookedReqAddr = "[redacted]"
		}
		index++
	}
	s.Mutex.RUnlock()

	slices.SortFunc(entries, func(lhs, rhs dumpStreamEntry) int {
		if ret := cmp.Compare(lhs.Auth, rhs.Auth); ret != 0 {
			return ret
		}
		if ret := cmp.Compare(lhs.Connection, rhs.Connection); ret != 0 {
			return ret
		}
		if ret := cmp.Compare(lhs.Stream, rhs.Stream); ret != 0 {
			return ret
		}
		return 0
	})

	accept := r.Header.Get("Accept")

	if strings.Contains(accept, "text/plain") {
		// Generate netstat-like output for humans
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")

		// Print table header
		_, _ = fmt.Fprintln(w, formatDumpStreamLine("State", "Auth", "Connection", "Stream", "Req-Addr", "Hooked-Req-Addr", "TX-Bytes", "RX-Bytes", "Lifetime", "Last-Active"))
		for _, entry := range entries {
			_, _ = fmt.Fprintln(w, entry.String())
		}
		return
	}

	// Response with json by default
	wrapper := struct {
		Streams []dumpStreamEntry `json:"streams"`
	}{entries}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	err := json.NewEncoder(w).Encode(&wrapper)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *trafficStatsServerImpl) kick(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		http.Error(w, "unsupported content-type", http.StatusUnsupportedMediaType)
		return
	}
	var ids []string
	err := json.NewDecoder(r.Body).Decode(&ids)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.Mutex.Lock()
	for _, id := range ids {
		s.KickMap[id] = struct{}{}
	}
	s.Mutex.Unlock()

	w.WriteHeader(http.StatusOK)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *trafficStatsServerImpl) getHealth(w http.ResponseWriter, r *http.Request) {
	s.Mutex.RLock()
	fn := s.HealthProvider
	startedAt := s.StartedAt
	s.Mutex.RUnlock()

	info := HealthInfo{
		Status:      "ok",
		HideReqAddr: s.isHideReqAddr(),
		UptimeSec:   int64(time.Since(startedAt).Seconds()),
	}
	if fn != nil {
		provided := fn()
		if provided.Status != "" {
			info.Status = provided.Status
		}
		info.Version = provided.Version
		info.Obfs = provided.Obfs
		info.Strict = provided.Strict
		info.HideReqAddr = provided.HideReqAddr || info.HideReqAddr
		if provided.UptimeSec > 0 {
			info.UptimeSec = provided.UptimeSec
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(info)
}

func (s *trafficStatsServerImpl) getUsers(w http.ResponseWriter, r *http.Request) {
	s.Mutex.RLock()
	mgr := s.UserManager
	s.Mutex.RUnlock()
	if mgr == nil {
		writeJSONError(w, http.StatusNotImplemented, "dynamic user management is not enabled")
		return
	}
	users := mgr.ListUsers()
	if users == nil {
		users = []UserInfo{}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string][]UserInfo{"users": users})
}

func (s *trafficStatsServerImpl) upsertUser(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported content-type")
		return
	}
	s.Mutex.RLock()
	mgr := s.UserManager
	s.Mutex.RUnlock()
	if mgr == nil {
		writeJSONError(w, http.StatusNotImplemented, "dynamic user management is not enabled")
		return
	}
	var req struct {
		ID       string `json:"id"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json payload")
		return
	}
	id := strings.TrimSpace(req.ID)
	pw := req.Password
	if id == "" || pw == "" {
		writeJSONError(w, http.StatusBadRequest, "id and password are required")
		return
	}
	if strings.Contains(id, "/") {
		writeJSONError(w, http.StatusBadRequest, "id must not contain '/'")
		return
	}
	if err := mgr.UpsertUser(id, pw); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "id": id})
}

func (s *trafficStatsServerImpl) deleteUser(w http.ResponseWriter, r *http.Request) {
	s.Mutex.RLock()
	mgr := s.UserManager
	s.Mutex.RUnlock()
	if mgr == nil {
		writeJSONError(w, http.StatusNotImplemented, "dynamic user management is not enabled")
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/users/")
	id, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(id) == "" || strings.Contains(id, "/") {
		writeJSONError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	if !mgr.DeleteUser(id) {
		writeJSONError(w, http.StatusNotFound, "user not found")
		return
	}
	// Disconnect active sessions belonging to the revoked user.
	s.Mutex.Lock()
	s.KickMap[id] = struct{}{}
	s.Mutex.Unlock()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "id": id})
}
