package webrtc

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
)

func TestSessionMigrationRemovesOldAddrAndOldICEUser(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()

	secret := DeriveSTUNSecret("test-secret")
	srv := WrapServerPacketConnWithConfig(pc, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	}).(*ServerPacketConnUDP)
	defer srv.Close()

	addr1 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41001}
	addr2 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41002}

	// Register initial session at addr1 with userA.
	req1, err := buildSTUNBindingRequestWithICE("userA:1", secret, 100, 200)
	if err != nil {
		t.Fatalf("buildSTUNBindingRequestWithICE(1) failed: %v", err)
	}
	if _, ok := srv.handleSTUNBindingRequest(req1, addr1); !ok {
		t.Fatal("initial STUN binding request rejected")
	}

	val, ok := srv.sessions.Load(addr1.String())
	if !ok {
		t.Fatal("expected session at addr1")
	}
	sess := val.(*clientSession)
	// Simulate established SRTP context so migration activates on hop.
	sess.srtp.Store(&srtpPair{})
	sess.remoteAddr.Store(remoteAddrBox{addr: addr1})

	// Migrate to addr2 with userA.
	req2, err := buildSTUNBindingRequestWithICE("userA:1", secret, 100, 200)
	if err != nil {
		t.Fatalf("buildSTUNBindingRequestWithICE(2) failed: %v", err)
	}
	if _, ok := srv.handleSTUNBindingRequest(req2, addr2); !ok {
		t.Fatal("migrated STUN binding request rejected")
	}

	if _, exists := srv.sessions.Load(addr1.String()); exists {
		t.Fatal("old address key still present in sessions after migration")
	}
	val2, ok := srv.sessions.Load(addr2.String())
	if !ok || val2.(*clientSession) != sess {
		t.Fatal("expected migrated session pointer at addr2")
	}
	if got := atomic.LoadInt64(&srv.sessionCount); got != 1 {
		t.Fatalf("expected sessionCount=1 after migration, got %d", got)
	}

	// Rotate ICE username on the same endpoint and confirm old username is evicted.
	req3, err := buildSTUNBindingRequestWithICE("userB:2", secret, 100, 200)
	if err != nil {
		t.Fatalf("buildSTUNBindingRequestWithICE(3) failed: %v", err)
	}
	if _, ok := srv.handleSTUNBindingRequest(req3, addr2); !ok {
		t.Fatal("rotated STUN binding request rejected")
	}
	if _, exists := srv.userSessions.Load("userA:1"); exists {
		t.Fatal("old iceUsername leaked in userSessions after rotation")
	}
	if uVal, ok := srv.userSessions.Load("userB:2"); !ok || uVal.(*clientSession) != sess {
		t.Fatal("expected new iceUsername to map to the existing session")
	}
}

func TestDTLSDemuxConnShortBuffer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()

	d := newDTLSDemuxConn(pc, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 42000})
	defer d.Close()

	d.inCh <- []byte{1, 2, 3, 4, 5, 6, 7, 8}

	shortBuf := make([]byte, 4)
	n, _, err := d.ReadFrom(shortBuf)
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("expected io.ErrShortBuffer, got n=%d err=%v", n, err)
	}
}
