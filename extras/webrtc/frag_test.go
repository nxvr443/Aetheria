package webrtc

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestSplitRTPPayload(t *testing.T) {
	if got := splitRTPPayload(make([]byte, maxRTPFragPayload), maxRTPFragPayload); got != nil {
		t.Fatalf("expected nil for payload at threshold, got %d chunks", len(got))
	}

	p1250 := make([]byte, 1250)
	for i := range p1250 {
		p1250[i] = byte(i)
	}
	uniqueSizes := make(map[int]bool)
	sawExtraSlice := false
	for iter := 0; iter < 64; iter++ {
		chunks := splitRTPPayload(p1250, maxRTPFragPayload)
		if len(chunks) < 2 || len(chunks) > 3 {
			t.Fatalf("expected 2 or 3 chunks for 1250B, got %d", len(chunks))
		}
		if len(chunks) == 3 {
			sawExtraSlice = true
		}
		var joined []byte
		for _, c := range chunks {
			if len(c) < 1 || len(c) > maxRTPFragPayload {
				t.Fatalf("chunk size %d out of bounds [1, %d]", len(c), maxRTPFragPayload)
			}
			uniqueSizes[len(c)] = true
			joined = append(joined, c...)
		}
		if !bytes.Equal(joined, p1250) {
			t.Fatalf("rejoined chunks mismatch original payload")
		}
	}
	if len(uniqueSizes) < 6 {
		t.Fatalf("expected varied chunk sizes to flatten histogram, got only %d unique sizes", len(uniqueSizes))
	}
	if !sawExtraSlice {
		t.Fatalf("expected at least one 3-slice split across 64 iterations for 1250B")
	}

	p1350 := make([]byte, 1350)
	chunks := splitRTPPayload(p1350, maxRTPFragPayload)
	if len(chunks) < 3 || len(chunks) > 4 {
		t.Fatalf("expected 3 or 4 chunks for 1350B, got %d", len(chunks))
	}
	total := 0
	for i, c := range chunks {
		if len(c) < 1 || len(c) > maxRTPFragPayload {
			t.Fatalf("chunk %d: size %d out of bounds [1, %d]", i, len(c), maxRTPFragPayload)
		}
		total += len(c)
	}
	if total != len(p1350) {
		t.Fatalf("expected total %dB, got %dB", len(p1350), total)
	}
}

func TestRTPFragReassembler(t *testing.T) {
	var r rtpFragReassembler
	now := time.Now().UnixNano()
	dst := make([]byte, 2048)

	orig := make([]byte, 1250)
	_, _ = rand.Read(orig)
	chunks := splitRTPPayload(orig, maxRTPFragPayload)
	total := uint8(len(chunks))

	// Out-of-order + duplicate final chunk
	if n, ok := r.push(dst, 7, total-1, total, chunks[total-1], now); ok || n != 0 {
		t.Fatalf("expected incomplete after first chunk, got n=%d ok=%v", n, ok)
	}
	if n, ok := r.push(dst, 7, total-1, total, chunks[total-1], now); ok || n != 0 {
		t.Fatalf("expected duplicate chunk to remain incomplete, got n=%d ok=%v", n, ok)
	}
	var n int
	var ok bool
	for i := uint8(0); i < total-1; i++ {
		n, ok = r.push(dst, 7, i, total, chunks[i], now)
		if i < total-2 && (ok || n != 0) {
			t.Fatalf("expected incomplete after chunk %d, got n=%d ok=%v", i, n, ok)
		}
	}
	if !ok || n != len(orig) {
		t.Fatalf("expected reassembled %dB, got n=%d ok=%v", len(orig), n, ok)
	}
	if !bytes.Equal(dst[:n], orig) {
		t.Fatalf("reassembled payload mismatch")
	}

	// TTL eviction
	if _, ok := r.push(dst, 9, 0, total, chunks[0], now); ok {
		t.Fatalf("expected incomplete")
	}
	expiredNow := now + int64(rtpFragTTL) + int64(time.Millisecond)
	for i := uint8(1); i < total; i++ {
		if _, ok := r.push(dst, 9, i, total, chunks[i], expiredNow); ok {
			t.Fatalf("expected expired fragment group not to reassemble")
		}
	}

	// Buffer too small
	small := make([]byte, 100)
	for i := uint8(0); i < total; i++ {
		if _, ok := r.push(small, 11, i, total, chunks[i], expiredNow); ok {
			t.Fatalf("expected failure when dst is smaller than reassembled datagram")
		}
	}
}

func TestVP8FragmentedSRTPRoundTrip(t *testing.T) {
	key := make([]byte, 16)
	salt := make([]byte, 12)
	_, _ = rand.Read(key)
	_, _ = rand.Read(salt)

	tx, err := newSRTPContext(key, salt)
	if err != nil {
		t.Fatalf("newSRTPContext tx: %v", err)
	}
	rx, err := newSRTPContext(key, salt)
	if err != nil {
		t.Fatalf("newSRTPContext rx: %v", err)
	}

	var txMedia, rxMedia rtpMediaState
	txMedia.rotate()
	rxMedia.rotate()

	orig := make([]byte, 1250)
	_, _ = rand.Read(orig)
	chunks := splitRTPPayload(orig, maxRTPFragPayload)
	if len(chunks) < 2 || len(chunks) > 3 {
		t.Fatalf("expected 2 or 3 chunks, got %d", len(chunks))
	}

	now := time.Now()
	nowNs := now.UnixNano()
	dst := make([]byte, 2048)

	sawPadded := false
	for iter := 0; iter < 32; iter++ {
		_, _ = rand.Read(orig)
		chunks = splitRTPPayload(orig, maxRTPFragPayload)
		if len(chunks) < 2 || len(chunks) > 3 {
			t.Fatalf("expected 2 or 3 chunks, got %d", len(chunks))
		}
		fragID := uint8(iter + 1)
		for i, chunk := range chunks {
			buf := make([]byte, 1500)
			marker := i == len(chunks)-1
			sameTS := i > 0
			meta := [2]byte{fragID, (uint8(i) << 4) | uint8(len(chunks))}
			n := wrapMediaPacketWithMeta(buf, chunk, &txMedia, now, false, sameTS, &marker, false, &meta, tx)
			if n <= 0 {
				t.Fatalf("wrap chunk %d failed", i)
			}
			if n >= 689 {
				t.Fatalf("chunk %d wire UDP length %d >= 689B (Vodafone safe limit)", i, n)
			}
			if (buf[0] & rtpFlagPadding) != 0 {
				sawPadded = true
			}

			decLen, _, _, ok := unwrapRTPPacketWithFrag(dst, buf[:n], rx, nil, &rxMedia.fragReasm, nowNs, 0)
			if !ok {
				t.Fatalf("unwrap chunk %d failed", i)
			}
			if i < len(chunks)-1 {
				if decLen != 0 {
					t.Fatalf("expected 0B before final fragment, got %dB", decLen)
				}
			} else {
				if decLen != len(orig) {
					t.Fatalf("expected %dB after final fragment, got %dB", len(orig), decLen)
				}
				if !bytes.Equal(dst[:decLen], orig) {
					t.Fatalf("round-trip payload mismatch")
				}
			}
		}
	}
	if !sawPadded {
		t.Fatalf("expected at least one fragment with RFC 3550 padding enabled across 32 frames")
	}
}
