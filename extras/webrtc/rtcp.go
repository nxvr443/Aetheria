package webrtc

import (
	"crypto/rand"
	"encoding/binary"
	"sync/atomic"
	"time"
)

func fillJunk(buf []byte, seq uint16, ts uint32) {
	_, _ = rand.Read(buf)
	if len(buf) >= 6 {
		buf[0] ^= byte(seq >> 8)
		buf[1] ^= byte(seq)
		buf[2] ^= byte(ts >> 24)
		buf[3] ^= byte(ts >> 16)
		buf[4] ^= byte(ts >> 8)
		buf[5] ^= byte(ts)
	}
}

// sealSRTCPPacketWithCipher encrypts a plain RTCP or Compound RTCP packet according to RFC 7714 Section 9.2:
// Header(8B) || Ciphertext || AuthTag(16B) || ESRTCP_Trailer(4B).
func sealSRTCPPacketWithCipher(compound []byte, senderSSRC, srtcpIndex uint32, tx *srtpContext) []byte {
	if tx == nil || tx.cipher == nil {
		return nil
	}
	var trailer [4]byte
	binary.BigEndian.PutUint32(trailer[:], 0x80000000|(srtcpIndex&0x7FFFFFFF))

	// AAD = first 8 bytes of RTCP header || 4-byte ESRTCP word (RFC 7714 Section 9.2)
	var aad [12]byte
	copy(aad[:8], compound[:8])
	copy(aad[8:], trailer[:])

	nonce := tx.cipher.computeSRTCPNonce(senderSSRC, srtcpIndex)
	cipherAndTag := tx.cipher.aead.Seal(nil, nonce[:], compound[8:], aad[:])

	out := make([]byte, 8+len(cipherAndTag)+4)
	copy(out[0:8], compound[0:8])
	copy(out[8:8+len(cipherAndTag)], cipherAndTag)
	copy(out[8+len(cipherAndTag):], trailer[:])
	return out
}

// decryptSRTCPCompoundWithCiphers verifies and decrypts an RFC 7714 Section 9.2 SRTCP packet,
// returning the reconstructed plaintext compound RTCP buffer and SRTCP index.
func decryptSRTCPCompoundWithCiphers(raw []byte, rx, prevRx *srtpContext, nowNs, prevUntilNs int64) (compound []byte, srtcpIndex uint32, eFlag bool, ok bool) {
	if rx == nil || rx.cipher == nil {
		return nil, 0, false, false
	}
	if len(raw) < 8+16+4 {
		return nil, 0, false, false
	}
	senderSSRC := binary.BigEndian.Uint32(raw[4:8])
	trailer := raw[len(raw)-4:]
	trailerWord := binary.BigEndian.Uint32(trailer)
	eFlag = (trailerWord & 0x80000000) != 0
	srtcpIndex = trailerWord & 0x7FFFFFFF
	if !eFlag {
		return nil, srtcpIndex, false, false
	}

	var aad [12]byte
	copy(aad[:8], raw[:8])
	copy(aad[8:], trailer)

	nonce := rx.cipher.computeSRTCPNonce(senderSSRC, srtcpIndex)
	plainBody, err := rx.cipher.aead.Open(nil, nonce[:], raw[8:len(raw)-4], aad[:])
	if err != nil && prevRx != nil && prevRx.cipher != nil && nowNs <= prevUntilNs {
		nonce = prevRx.cipher.computeSRTCPNonce(senderSSRC, srtcpIndex)
		plainBody, err = prevRx.cipher.aead.Open(nil, nonce[:], raw[8:len(raw)-4], aad[:])
	}
	if err != nil {
		return nil, srtcpIndex, true, false
	}

	full := make([]byte, 8+len(plainBody))
	copy(full[:8], raw[:8])
	copy(full[8:], plainBody)
	return full, srtcpIndex, true, true
}

// buildRTCPTransportCCPayload constructs an RFC 8888 / draft-holmer RTPFB Transport-Wide
// Congestion Control feedback packet (PT=205, FMT=15) from recently received peer RTP packets.
func buildRTCPTransportCCPayload(media *rtpMediaState, senderSSRC uint32, mediaSSRC uint32) []byte {
	samples := media.drainTWCCSamples(96)
	if len(samples) == 0 {
		return nil
	}
	for i := 1; i < len(samples); i++ {
		for j := i; j > 0 && int16(samples[j].seq-samples[j-1].seq) < 0; j-- {
			samples[j], samples[j-1] = samples[j-1], samples[j]
		}
	}
	dedup := samples[:0]
	for _, s := range samples {
		if len(dedup) > 0 && dedup[len(dedup)-1].seq == s.seq {
			continue
		}
		if len(dedup) > 0 && uint16(s.seq-dedup[0].seq) >= 96 {
			break
		}
		dedup = append(dedup, s)
	}
	if len(dedup) == 0 {
		return nil
	}

	baseSeq := dedup[0].seq
	statusCount := int(uint16(dedup[len(dedup)-1].seq-baseSeq)) + 1

	refUnit64 := dedup[0].recvNs / 64_000_000
	refTime24 := uint32(refUnit64) & 0x00FFFFFF
	prevQuantNs := refUnit64 * 64_000_000

	symbols := make([]byte, statusCount)
	var deltas []byte
	allSmallDelta := true

	si := 0
	for slot := 0; slot < statusCount; slot++ {
		targetSeq := baseSeq + uint16(slot)
		if si < len(dedup) && dedup[si].seq == targetSeq {
			deltaTicks := (dedup[si].recvNs - prevQuantNs) / 250_000
			if deltaTicks >= 0 && deltaTicks <= 255 {
				symbols[slot] = 1 // received, small delta (1 byte)
				deltas = append(deltas, byte(deltaTicks))
				prevQuantNs += deltaTicks * 250_000
			} else {
				allSmallDelta = false
				if deltaTicks < -32768 {
					deltaTicks = -32768
				} else if deltaTicks > 32767 {
					deltaTicks = 32767
				}
				symbols[slot] = 2 // received, large/negative delta (2 bytes)
				var d2 [2]byte
				binary.BigEndian.PutUint16(d2[:], uint16(int16(deltaTicks)))
				deltas = append(deltas, d2[0], d2[1])
				prevQuantNs += deltaTicks * 250_000
			}
			si++
		} else {
			allSmallDelta = false
			symbols[slot] = 0 // not received
		}
	}

	var chunks []byte
	if allSmallDelta && statusCount <= 0x1FFF {
		var c [2]byte
		binary.BigEndian.PutUint16(c[:], uint16(0x2000)|uint16(statusCount))
		chunks = append(chunks, c[0], c[1])
	} else {
		for i := 0; i < statusCount; i += 7 {
			word := uint16(0xC000)
			for j := 0; j < 7 && i+j < statusCount; j++ {
				word |= uint16(symbols[i+j]&0x03) << uint(12-2*j)
			}
			var c [2]byte
			binary.BigEndian.PutUint16(c[:], word)
			chunks = append(chunks, c[0], c[1])
		}
	}

	rawLen := 20 + len(chunks) + len(deltas)
	padLen := (4 - (rawLen % 4)) % 4
	totalLen := rawLen + padLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x8F // V=2, FMT=15 (Transport-Wide CC Feedback)
	if padLen > 0 {
		pkt[0] |= rtpFlagPadding
		pkt[totalLen-1] = byte(padLen)
	}
	pkt[1] = PayloadTypeRTCPRTPFB
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen/4-1))
	binary.BigEndian.PutUint32(pkt[4:8], senderSSRC)
	binary.BigEndian.PutUint32(pkt[8:12], mediaSSRC)
	binary.BigEndian.PutUint16(pkt[12:14], baseSeq)
	binary.BigEndian.PutUint16(pkt[14:16], uint16(statusCount))
	pkt[16] = byte(refTime24 >> 16)
	pkt[17] = byte(refTime24 >> 8)
	pkt[18] = byte(refTime24)
	pkt[19] = uint8(atomic.AddUint32(&media.twccFbCount, 1) - 1)

	copy(pkt[20:], chunks)
	copy(pkt[20+len(chunks):], deltas)
	return pkt
}

// buildSRTCPTransportCCFeedback emits a standalone RFC 5506 Reduced-Size SRTCP
// RTPFB Transport-Wide Congestion Control feedback packet (PT=205, FMT=15).
func buildSRTCPTransportCCFeedback(media *rtpMediaState, tx *srtpContext) []byte {
	if tx == nil {
		return nil
	}
	senderSSRC := atomic.LoadUint32(&media.videoSSRC)
	if atomic.LoadUint32(&media.txVideoPackets) == 0 || senderSSRC == 0 {
		senderSSRC = atomic.LoadUint32(&media.audioSSRC)
	}
	mediaSSRC := atomic.LoadUint32(&media.peerVideo.ssrc)
	if mediaSSRC == 0 {
		mediaSSRC = atomic.LoadUint32(&media.peerAudio.ssrc)
	}
	if senderSSRC == 0 || mediaSSRC == 0 {
		return nil
	}
	twcc := buildRTCPTransportCCPayload(media, senderSSRC, mediaSSRC)
	if len(twcc) == 0 {
		return nil
	}
	srtcpIndex := atomic.AddUint32(&media.srtcpIndex, 1)
	return sealSRTCPPacketWithCipher(twcc, senderSSRC, srtcpIndex, tx)
}

func extrapolateRTPTS(baseTS uint32, baseNs, nowNs int64, clockHz uint64) uint32 {
	if baseNs == 0 || nowNs <= baseNs {
		return baseTS
	}
	elapsedNs := nowNs - baseNs
	if elapsedNs > int64(24*time.Hour) {
		return baseTS
	}
	return baseTS + uint32((uint64(elapsedNs)*clockHz)/1_000_000_000)
}

func (m *rtpMediaState) snapshotRTCPClock(trackAudio bool, now time.Time) (senderSSRC, rtpTS, txPkts, txOcts uint32, cname [16]byte) {
	nowNs := now.UnixNano()
	if trackAudio {
		senderSSRC = atomic.LoadUint32(&m.audioSSRC)
		txPkts = atomic.LoadUint32(&m.txAudioPackets)
		txOcts = atomic.LoadUint32(&m.txAudioOctets)
		m.audioMu.Lock()
		baseTS := atomic.LoadUint32(&m.audioTS)
		baseNs := m.lastAudioTSNano
		m.audioMu.Unlock()
		rtpTS = extrapolateRTPTS(baseTS, baseNs, nowNs, 48000)

		m.videoMu.Lock()
		cname = m.cname
		m.videoMu.Unlock()
		return
	}
	senderSSRC = atomic.LoadUint32(&m.videoSSRC)
	txPkts = atomic.LoadUint32(&m.txVideoPackets)
	txOcts = atomic.LoadUint32(&m.txVideoOctets)
	m.videoMu.Lock()
	baseTS := atomic.LoadUint32(&m.videoTS)
	baseNs := m.lastVideoTSNano
	cname = m.cname
	m.videoMu.Unlock()
	rtpTS = extrapolateRTPTS(baseTS, baseNs, nowNs, 90000)
	return
}

// buildSRTCPCompoundReport builds an RFC 3550 Section 6.1/6.4.1 Compound RTCP packet
// for either the audio or video SSRC: SR (PT=200) + SDES CNAME (PT=202) and optional
// draft-holmer RTPFB Transport-CC Feedback (PT=205, FMT=15), encrypted per RFC 7714 Section 9.2.
func buildSRTCPCompoundReport(media *rtpMediaState, now time.Time, trackAudio bool, includeFeedback bool, tx *srtpContext) []byte {
	if tx == nil {
		return nil
	}
	senderSSRC, rtpTS, txPkts, txOcts, cname := media.snapshotRTCPClock(trackAudio, now)
	var peer *peerStreamStats
	if trackAudio {
		peer = &media.peerAudio
	} else {
		peer = &media.peerVideo
	}
	if senderSSRC == 0 {
		senderSSRC = atomic.LoadUint32(&media.audioSSRC)
	}

	sourceSSRC, highestSeq, lostWord, jitterTicks, lsr, dlsr := peer.snapshotReport(now.UnixNano())
	srtcpIndex := atomic.AddUint32(&media.srtcpIndex, 1)

	var twcc []byte
	if includeFeedback {
		fbMediaSSRC := atomic.LoadUint32(&media.peerVideo.ssrc)
		if fbMediaSSRC == 0 {
			fbMediaSSRC = atomic.LoadUint32(&media.peerAudio.ssrc)
		}
		if fbMediaSSRC != 0 {
			twcc = buildRTCPTransportCCPayload(media, senderSSRC, fbMediaSSRC)
		}
	}

	srLen := 28
	rc := byte(0)
	if sourceSSRC != 0 {
		srLen = 52
		rc = 1
	}

	compound := make([]byte, srLen+28+len(twcc))

	// 1. RTCP Sender Report (PT=200) with per-SSRC TxPkts/TxOctets per RFC 3550 Section 6.4.1
	compound[0] = 0x80 | rc
	compound[1] = PayloadTypeRTCPSR
	binary.BigEndian.PutUint16(compound[2:4], uint16(srLen/4-1))
	binary.BigEndian.PutUint32(compound[4:8], senderSSRC)

	// Sender Info (20 bytes at offset 8..28)
	ntpSec := uint64(now.Unix()) + ntpUnixEpochOffset
	ntpFrac := (uint64(now.Nanosecond()) << 32) / 1_000_000_000
	binary.BigEndian.PutUint32(compound[8:12], uint32(ntpSec))
	binary.BigEndian.PutUint32(compound[12:16], uint32(ntpFrac))
	binary.BigEndian.PutUint32(compound[16:20], rtpTS)
	binary.BigEndian.PutUint32(compound[20:24], txPkts)
	binary.BigEndian.PutUint32(compound[24:28], txOcts)

	if rc == 1 {
		binary.BigEndian.PutUint32(compound[28:32], sourceSSRC)
		binary.BigEndian.PutUint32(compound[32:36], lostWord)
		binary.BigEndian.PutUint32(compound[36:40], highestSeq)
		binary.BigEndian.PutUint32(compound[40:44], jitterTicks)
		binary.BigEndian.PutUint32(compound[44:48], lsr)
		binary.BigEndian.PutUint32(compound[48:52], dlsr)
	}

	// 2. RTCP SDES (PT=202, SC=1, length=6 words -> 28 bytes)
	sdes := compound[srLen : srLen+28]
	sdes[0] = 0x81 // V=2, P=0, SC=1
	sdes[1] = PayloadTypeRTCPSDES
	binary.BigEndian.PutUint16(sdes[2:4], 6)
	binary.BigEndian.PutUint32(sdes[4:8], senderSSRC)
	sdes[8] = 1  // CNAME item
	sdes[9] = 16 // CNAME length
	copy(sdes[10:26], cname[:])
	sdes[26] = 0 // END item
	sdes[27] = 0 // 32-bit padding

	// 3. Optional RTPFB Transport-Wide CC Feedback (PT=205, FMT=15)
	if len(twcc) > 0 {
		copy(compound[srLen+28:], twcc)
	}

	return sealSRTCPPacketWithCipher(compound, senderSSRC, srtcpIndex, tx)
}

// buildSRTCPReceiverReportWithCipher constructs an RFC 7714 Section 9.2 / RFC 3550 SRTCP Receiver Report.
func buildSRTCPReceiverReportWithCipher(senderSSRC, sourceSSRC uint32, highestSeq uint32, srtcpIndex uint32, tx *srtpContext) []byte {
	compound := make([]byte, 32)
	compound[0] = 0x81              // V=2, P=0, Count=1
	compound[1] = PayloadTypeRTCPRR // PT=201 Receiver Report
	binary.BigEndian.PutUint16(compound[2:4], 7)
	binary.BigEndian.PutUint32(compound[4:8], senderSSRC)

	binary.BigEndian.PutUint32(compound[8:12], sourceSSRC)
	binary.BigEndian.PutUint32(compound[16:20], highestSeq)
	binary.BigEndian.PutUint32(compound[20:24], uint32(randRange(12, 36)))
	return sealSRTCPPacketWithCipher(compound, senderSSRC, srtcpIndex, tx)
}
