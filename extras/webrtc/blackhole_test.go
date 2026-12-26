package webrtc

import (
	"testing"
	"time"
)

func TestDeriveTOTPPort(t *testing.T) {
	const minP, maxP = 20000, 30000

	p1 := DeriveTOTPPort("secret-a", 100, minP, maxP)
	p2 := DeriveTOTPPort("secret-a", 100, minP, maxP)
	if p1 != p2 {
		t.Fatalf("expected deterministic port, got %d vs %d", p1, p2)
	}
	if p1 < minP || p1 > maxP {
		t.Fatalf("port %d out of range [%d, %d]", p1, minP, maxP)
	}

	pNextBucket := DeriveTOTPPort("secret-a", 101, minP, maxP)
	pOtherSecret := DeriveTOTPPort("secret-b", 100, minP, maxP)
	if pNextBucket == p1 && pOtherSecret == p1 {
		t.Fatalf("unexpected collision across bucket and secret: %d", p1)
	}

	if got := DeriveTOTPPort("secret-a", 100, 0, 30000); got != 0 {
		t.Fatalf("expected 0 when minPort=0, got %d", got)
	}
	if got := DeriveTOTPPort("secret-a", 100, 30000, 20000); got != 0 {
		t.Fatalf("expected 0 when maxPort<minPort, got %d", got)
	}
}

func TestIsSilentBlackhole(t *testing.T) {
	now := time.Now().UnixNano()
	thr := DefaultSilentBlackholeThreshold
	cd := DefaultBlackholeHopCooldown

	// Not established yet.
	if isSilentBlackhole(now, now, 0, 0, thr, cd) {
		t.Fatal("should not trigger without prior inbound packet")
	}
	// Idle link (no recent outbound sends).
	if isSilentBlackhole(now, now-int64(10*time.Second), now-int64(10*time.Second), 0, thr, cd) {
		t.Fatal("should not trigger on idle link")
	}
	// Healthy active link (recent inbound packet).
	if isSilentBlackhole(now, now-int64(100*time.Millisecond), now-int64(1*time.Second), 0, thr, cd) {
		t.Fatal("should not trigger when inbound traffic is recent")
	}
	// Silent blackhole: sending recently, no inbound for 5s.
	if !isSilentBlackhole(now, now-int64(100*time.Millisecond), now-int64(5*time.Second), 0, thr, cd) {
		t.Fatal("expected blackhole trigger")
	}
	// Cooldown active.
	if isSilentBlackhole(now, now-int64(100*time.Millisecond), now-int64(5*time.Second), now-int64(2*time.Second), thr, cd) {
		t.Fatal("should respect cooldown")
	}
}
