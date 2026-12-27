package webrtc

import (
	"net"
	"testing"
	"time"
)

func TestServerSTUNAuthIPGraceWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	spc := &ServerPacketConn{
		nowFunc:     func() time.Time { return now },
		stunAuthIPs: make(map[string]int64),
	}

	addrA := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 41000}
	addrB := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 52000}
	otherIP := &net.UDPAddr{IP: net.ParseIP("203.0.113.99"), Port: 52000}

	if spc.hasRecentSTUNAuthIP(addrB) {
		t.Fatal("expected grace window to be closed before auth STUN")
	}

	spc.recordSTUNAuthIP(addrA)

	if !spc.hasRecentSTUNAuthIP(addrB) {
		t.Fatal("expected rotated source port on same IP to be allowed within grace window")
	}
	if spc.hasRecentSTUNAuthIP(otherIP) {
		t.Fatal("expected different IP to be rejected")
	}

	now = now.Add(stunIPGraceWindow + time.Millisecond)
	if spc.hasRecentSTUNAuthIP(addrB) {
		t.Fatal("expected grace window to expire after 5s")
	}
}
