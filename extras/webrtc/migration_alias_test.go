package webrtc

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestMigrationAliasWriteToDoesNotFailOrLeak(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	defer srvUDP.Close()

	oldUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen old client udp: %v", err)
	}
	defer oldUDP.Close()

	newUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen new client udp: %v", err)
	}
	defer newUDP.Close()

	secret := DeriveSTUNSecret("migration-alias-secret")
	rawSrv := WrapServerPacketConnWithConfig(srvUDP, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer rawSrv.Close()
	srv := rawSrv.(*ServerPacketConnUDP).ServerPacketConn
	srv.disableAutoKeepalive = true

	// Seed an established WebRTC session on oldUDP.
	oldAddr := oldUDP.LocalAddr().(*net.UDPAddr)
	newAddr := newUDP.LocalAddr().(*net.UDPAddr)
	oldKey := oldAddr.String()
	sess := srv.getOrCreateSession(oldKey)
	if sess == nil {
		t.Fatalf("failed to create initial session")
	}
	key := make([]byte, 16)
	salt := make([]byte, 12)
	tx, err := newSRTPContext(key, salt)
	if err != nil {
		t.Fatalf("newSRTPContext: %v", err)
	}
	sess.srtp.Store(&srtpPair{tx: tx, rx: tx})
	atomic.StoreUint32(&sess.mode, uint32(modeWebRTCRTP))
	atomic.StoreUint32(&sess.state, uint32(stateSignaled))
	sess.remoteAddr.Store(remoteAddrBox{addr: oldAddr})
	srv.bindSessionICEUser(sess, "ice-user-1")

	// Simulate STUN port hop from oldAddr -> newAddr.
	req, err := buildSTUNBindingRequest("ice-user-1", secret)
	if err != nil {
		t.Fatalf("buildSTUNBindingRequest: %v", err)
	}
	if _, ok := srv.handleSTUNBindingRequest(req, newAddr); !ok {
		t.Fatalf("expected authenticated STUN hop to succeed")
	}

	// WriteTo(oldAddr) must NOT return errSRTPNotReady and must redirect to newAddr.
	payload := []byte("after-hop-in-flight-quic-frame")
	n, err := srv.WriteTo(payload, oldAddr)
	if err != nil {
		t.Fatalf("WriteTo(oldAddr) returned fatal error after hop: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("WriteTo(oldAddr) wrote %d, want %d", n, len(payload))
	}

	if err := newUDP.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 2048)
	rn, _, err := newUDP.ReadFromUDP(buf)
	if err != nil || rn == 0 {
		t.Fatalf("expected redirected packet on newAddr, got rn=%d err=%v", rn, err)
	}

	// Unknown address in strict mode must silently drop without leaking a session.
	unknownAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	beforeCount := atomic.LoadInt64(&srv.sessionCount)
	n, err = srv.WriteTo([]byte("stale"), unknownAddr)
	if err != nil || n != 5 {
		t.Fatalf("WriteTo(unknownAddr) expected (5, nil), got (%d, %v)", n, err)
	}
	if got := atomic.LoadInt64(&srv.sessionCount); got != beforeCount {
		t.Fatalf("sessionCount leaked from %d to %d on WriteTo(unknownAddr)", beforeCount, got)
	}
	if _, exists := srv.sessions.Load(unknownAddr.String()); exists {
		t.Fatalf("orphan session created for unknownAddr in WriteTo")
	}
}
