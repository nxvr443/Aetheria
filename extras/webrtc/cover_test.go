package webrtc

import (
	"testing"
	"time"
)

func TestAdaptiveReverseVideoCover(t *testing.T) {
	var sched mediaSchedule
	var media rtpMediaState
	now := time.Unix(1700000000, 0).UnixNano()
	sched.init(now)

	if lvl := sched.activeCoverLevel(&media, now); lvl != 0 {
		t.Fatalf("expected initial cover level 0, got %d", lvl)
	}

	// Moderate incoming flow (~1 Mbps over 250ms) -> level 1
	sched.recordRXBytes(&media, 36*1024, now+int64(10*time.Millisecond))
	if lvl := sched.activeCoverLevel(&media, now+int64(20*time.Millisecond)); lvl != 1 {
		t.Fatalf("expected cover level 1 for moderate rx, got %d", lvl)
	}

	// Heavy incoming flow (~4+ Mbps over 250ms) -> level 2
	sched.recordRXBytes(&media, 100*1024, now+int64(50*time.Millisecond))
	if lvl := sched.activeCoverLevel(&media, now+int64(60*time.Millisecond)); lvl != 2 {
		t.Fatalf("expected cover level 2 for heavy rx, got %d", lvl)
	}

	// At level 2, next scheduled keepalive interval stays within [33ms, 60ms].
	fireAt := now + int64(500*time.Millisecond)
	sched.nextVideoKeepaliveNano = fireAt
	sched.lastVideoTxNano = 0
	if !sched.shouldSendVideoKeepalive(fireAt, true) {
		t.Fatalf("expected video keepalive to fire at scheduled timestamp")
	}
	nextDelta := time.Duration(sched.nextVideoKeepaliveNano - fireAt)
	if nextDelta < 33*time.Millisecond || nextDelta > 60*time.Millisecond {
		t.Fatalf("expected level-2 interval in [33ms, 60ms], got %v", nextDelta)
	}

	// Verify wire-safe frame lengths across all levels (< 689B after 48B overhead).
	for _, lvl := range []int32{0, 1, 2} {
		media.videoCoverLevel = lvl
		for i := 0; i < 64; i++ {
			n := media.nextVideoKeepaliveLen()
			if n < 145 || n > 638 {
				t.Fatalf("level %d keepalive len %d out of bounds [145, 638]", lvl, n)
			}
		}
	}

	// After hold window expires with no heavy rx, decays back to level 0.
	afterHold := now + int64(50*time.Millisecond) + rxCoverHoldNs + int64(time.Millisecond)
	if lvl := sched.activeCoverLevel(&media, afterHold); lvl != 0 {
		t.Fatalf("expected cover level decay to 0 after hold, got %d", lvl)
	}
	if media.videoCoverLevel != 0 {
		t.Fatalf("expected media.videoCoverLevel decay to 0, got %d", media.videoCoverLevel)
	}
}
