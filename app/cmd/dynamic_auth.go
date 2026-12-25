package cmd

import (
	"cmp"
	"crypto/subtle"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/trafficlogger"
)

type dynamicUserEntry struct {
	password  string
	createdAt time.Time
}

// DynamicUserStore provides thread-safe runtime user management for the HTTP Control API.
// It implements both server.Authenticator and trafficlogger.UserManager.
type DynamicUserStore struct {
	mu    sync.RWMutex
	users map[string]dynamicUserEntry
}

var (
	_ server.Authenticator      = (*DynamicUserStore)(nil)
	_ trafficlogger.UserManager = (*DynamicUserStore)(nil)
)

// NewDynamicUserStore initializes an empty runtime user store.
func NewDynamicUserStore() *DynamicUserStore {
	return &DynamicUserStore{
		users: make(map[string]dynamicUserEntry),
	}
}

// Authenticate checks auth against stored dynamic credentials using constant-time comparison.
// Supports both "id:password" and raw "password" forms.
func (d *DynamicUserStore) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	if auth == "" {
		return false, ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()

	if user, pass, ok := strings.Cut(auth, ":"); ok {
		if entry, exists := d.users[user]; exists {
			if subtle.ConstantTimeCompare([]byte(entry.password), []byte(pass)) == 1 {
				return true, user
			}
		}
		if entry, exists := d.users[strings.ToLower(user)]; exists {
			if subtle.ConstantTimeCompare([]byte(entry.password), []byte(pass)) == 1 {
				return true, strings.ToLower(user)
			}
		}
		return false, ""
	}

	for id, entry := range d.users {
		if subtle.ConstantTimeCompare([]byte(entry.password), []byte(auth)) == 1 {
			return true, id
		}
	}
	return false, ""
}

// ListUsers returns public user metadata sorted by ID without exposing passwords.
func (d *DynamicUserStore) ListUsers() []trafficlogger.UserInfo {
	d.mu.RLock()
	out := make([]trafficlogger.UserInfo, 0, len(d.users))
	for id, entry := range d.users {
		out = append(out, trafficlogger.UserInfo{
			ID:        id,
			CreatedAt: entry.createdAt.UTC().Format(time.RFC3339),
		})
	}
	d.mu.RUnlock()

	slices.SortFunc(out, func(a, b trafficlogger.UserInfo) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

// UpsertUser adds or updates a user credential.
func (d *DynamicUserStore) UpsertUser(id, password string) error {
	id = strings.TrimSpace(id)
	if id == "" || password == "" {
		return errors.New("id and password are required")
	}
	if strings.Contains(id, "/") {
		return errors.New("id must not contain '/'")
	}
	d.mu.Lock()
	entry, exists := d.users[id]
	if !exists {
		entry.createdAt = time.Now().UTC()
	}
	entry.password = password
	d.users[id] = entry
	d.mu.Unlock()
	return nil
}

// DeleteUser removes a user credential and returns true if it existed.
func (d *DynamicUserStore) DeleteUser(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.users[id]; !exists {
		return false
	}
	delete(d.users, id)
	return true
}

// ActivePasswords returns credential strings used to derive WebRTC STUN secrets.
func (d *DynamicUserStore) ActivePasswords() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, 0, len(d.users)*2)
	for id, entry := range d.users {
		out = append(out, id+":"+entry.password)
		if lower := strings.ToLower(id); lower != id {
			out = append(out, lower+":"+entry.password)
		}
		out = append(out, entry.password)
	}
	return out
}

// CombinedAuthenticator checks dynamically managed API users first, then falls back to static auth.
type CombinedAuthenticator struct {
	StaticAuth  server.Authenticator
	DynamicAuth *DynamicUserStore
}

func (c *CombinedAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	if c.DynamicAuth != nil {
		if ok, id := c.DynamicAuth.Authenticate(addr, auth, tx); ok {
			return ok, id
		}
	}
	if c.StaticAuth != nil {
		return c.StaticAuth.Authenticate(addr, auth, tx)
	}
	return false, ""
}
