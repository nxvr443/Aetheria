package webrtc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/hkdf"
)

type clientProtocolMode uint32

const (
	modeUnknown clientProtocolMode = iota
	modeStandardQUIC
	modeWebRTCRTP
)

type clientSessionState uint32

const (
	stateUnknown clientSessionState = iota
	stateSignaled
)

type remoteAddrBox struct {
	addr net.Addr
}

type peerStreamStats struct {
	mu              sync.Mutex
	ssrc            uint32
	baseSeq         uint32
	highestSeq      uint32
	receivedPackets uint32
	lastExpected    uint32
	lastReceived    uint32
	lastSRTS32      uint32
	lastSRNs        int64
	hasTransit      bool
	lastArrivalNs   int64
	lastRTPTS       uint32
	jitter          float64
}

func (p *peerStreamStats) reset() {
	p.mu.Lock()
	atomic.StoreUint32(&p.ssrc, 0)
	p.baseSeq = 0
	p.highestSeq = 0
	p.receivedPackets = 0
	p.lastExpected = 0
	p.lastReceived = 0
	p.lastSRTS32 = 0
	p.lastSRNs = 0
	p.hasTransit = false
	p.lastArrivalNs = 0
	p.lastRTPTS = 0
	p.jitter = 0
	p.mu.Unlock()
}

func (p *peerStreamStats) recordRTP(ssrc uint32, seq uint16, rtpTS uint32, arrivalNs int64, clockRate uint32) {
	p.mu.Lock()
	uSeq := uint32(seq)
	if atomic.LoadUint32(&p.ssrc) != ssrc {
		atomic.StoreUint32(&p.ssrc, ssrc)
		p.baseSeq = uSeq
		p.highestSeq = uSeq
		p.receivedPackets = 1
		p.lastExpected = 0
		p.lastReceived = 0
		p.lastRTPTS = rtpTS
		p.lastArrivalNs = arrivalNs
		p.hasTransit = arrivalNs > 0
		p.jitter = 0
		p.mu.Unlock()
		return
	}
	p.receivedPackets++
	prevLow := p.highestSeq & 0xFFFF
	delta := (uSeq - prevLow) & 0xFFFF
	if delta > 0 && delta < 0x8000 {
		cycles := p.highestSeq & 0xFFFF0000
		if uSeq < prevLow {
			cycles += 0x10000
		}
		p.highestSeq = cycles | uSeq
	}
	if arrivalNs > 0 && clockRate > 0 {
		if !p.hasTransit {
			p.lastArrivalNs = arrivalNs
			p.lastRTPTS = rtpTS
			p.hasTransit = true
		} else {
			// RFC 3550 Section 6.4.1 / A.8 interarrival jitter update
			dArrival := float64(arrivalNs-p.lastArrivalNs) * float64(clockRate) / 1_000_000_000.0
			dRTP := float64(int32(rtpTS - p.lastRTPTS))
			d := dArrival - dRTP
			if d < 0 {
				d = -d
			}
			p.jitter += (d - p.jitter) / 16.0
			p.lastArrivalNs = arrivalNs
			p.lastRTPTS = rtpTS
		}
	}
	p.mu.Unlock()
}

func (p *peerStreamStats) setSR(lsr uint32, recvNs int64) {
	p.mu.Lock()
	p.lastSRTS32 = lsr
	p.lastSRNs = recvNs
	p.mu.Unlock()
}

// snapshotReport computes RFC 3550 Section 6.4.1 / Appendix A.3 report block fields
// (highest extended sequence, 8-bit fraction lost + 24-bit cumulative lost, jitter, LSR, and DLSR).
func (p *peerStreamStats) snapshotReport(nowNs int64) (ssrc, highestSeq, lostWord, jitterTicks, lsr, dlsr uint32) {
	p.mu.Lock()
	ssrc = atomic.LoadUint32(&p.ssrc)
	if ssrc == 0 {
		p.mu.Unlock()
		return 0, 0, 0, 0, 0, 0
	}
	highestSeq = p.highestSeq
	expected := (highestSeq - p.baseSeq) + 1
	received := p.receivedPackets
	cumLost := int32(expected) - int32(received)
	if cumLost > 0x7FFFFF {
		cumLost = 0x7FFFFF
	} else if cumLost < -0x800000 {
		cumLost = -0x800000
	}
	expInterval := expected - p.lastExpected
	rcvInterval := received - p.lastReceived
	p.lastExpected = expected
	p.lastReceived = received
	var fracLost uint8
	if expInterval > 0 {
		lostInterval := int32(expInterval) - int32(rcvInterval)
		if lostInterval > 0 {
			f := (uint32(lostInterval) * 256) / expInterval
			if f > 255 {
				f = 255
			}
			fracLost = uint8(f)
		}
	}
	lostWord = (uint32(fracLost) << 24) | (uint32(cumLost) & 0x00FFFFFF)
	jitterTicks = uint32(p.jitter + 0.5)
	lsr = p.lastSRTS32
	if p.lastSRNs > 0 && nowNs > p.lastSRNs {
		deltaNs := uint64(nowNs - p.lastSRNs)
		dlsr = uint32((deltaNs * 65536) / 1_000_000_000)
	}
	p.mu.Unlock()
	return ssrc, highestSeq, lostWord, jitterTicks, lsr, dlsr
}

type twccSample struct {
	seq    uint16
	recvNs int64
}

// callPersona defines the unique mathematical and statistical profile of a WebRTC session,
// parameterized cryptographically via HKDF to eliminate static server-wide fingerprinting.
type callPersona struct {
	// Marker flush latency jitter (microseconds)
	markerBaseUs   int // 2800..5100 us
	markerJitterUs int // 200..800 us

	// Session rotation range (minutes)
	rotationBaseMin   int // 22..37 minutes
	rotationJitterMin int // 10..21 minutes

	// Speech & VAD acoustic model
	speechActivePct   int // probability of speech vs pause (55..76%)
	speechFramesMin   int // 10..15 frames
	speechFramesMax   int // 26..39 frames
	pauseFramesMin    int // 5..9 frames
	pauseFramesMax    int // 13..20 frames
	syllableFramesMin int // 2..4 frames
	syllableFramesMax int // 6..9 frames

	// Audio energy (RFC 6464 dBov)
	activeDBovMin int // 16..21 dBov
	activeDBovMax int // 38..43 dBov
	noiseDBovMin  int // 51..56 dBov
	noiseDBovMax  int // 64..71 dBov

	// VBR Opus keepalive payload byte ranges
	vbrSpeechMin int // 26..31 bytes
	vbrSpeechMax int // 96..111 bytes
	vbrNoiseMin  int // 4..6 bytes
	vbrNoiseMax  int // 14..18 bytes

	// Video scheduler pacing (milliseconds)
	videoKeepaliveMinMs int // 230..269 ms
	videoKeepaliveMaxMs int // 340..399 ms
	audioGapMinMs       int // 360..399 ms
	audioGapMaxMs       int // 410..459 ms
}

func deriveCallPersona(seed []byte) callPersona {
	if len(seed) == 0 {
		var rnd [32]byte
		_, _ = rand.Read(rnd[:])
		seed = rnd[:]
	}
	kdf := hkdf.New(sha256.New, seed, []byte("aetheria-webrtc-persona-salt-v1"), []byte("call-persona-params"))
	var buf [32]byte
	_, _ = io.ReadFull(kdf, buf[:])

	return callPersona{
		markerBaseUs:        2800 + int(buf[0]%24)*100,
		markerJitterUs:      200 + int(buf[1]%7)*100,
		rotationBaseMin:     22 + int(buf[2]%16),
		rotationJitterMin:   10 + int(buf[3]%12),
		speechActivePct:     55 + int(buf[4]%22),
		speechFramesMin:     10 + int(buf[5]%6),
		speechFramesMax:     26 + int(buf[6]%14),
		pauseFramesMin:      5 + int(buf[7]%5),
		pauseFramesMax:      13 + int(buf[8]%8),
		syllableFramesMin:   2 + int(buf[9]%3),
		syllableFramesMax:   6 + int(buf[10]%4),
		activeDBovMin:       16 + int(buf[11]%6),
		activeDBovMax:       36 + int(buf[12]%6),
		noiseDBovMin:        51 + int(buf[13]%6),
		noiseDBovMax:        64 + int(buf[14]%8),
		vbrSpeechMin:        26 + int(buf[15]%6),
		vbrSpeechMax:        96 + int(buf[16]%16),
		vbrNoiseMin:         4 + int(buf[17]%3),
		vbrNoiseMax:         14 + int(buf[18]%5),
		videoKeepaliveMinMs: 230 + int(buf[19]%40),
		videoKeepaliveMaxMs: 340 + int(buf[20]%60),
		audioGapMinMs:       360 + int(buf[21]%40),
		audioGapMaxMs:       410 + int(buf[22]%50),
	}
}

func (p *callPersona) ensureInit() {
	if p.markerBaseUs != 0 {
		return
	}
	*p = deriveCallPersona(nil)
}

func (p *callPersona) markerDuration() time.Duration {
	p.ensureInit()
	us := p.markerBaseUs + randRange(-p.markerJitterUs, p.markerJitterUs)
	if us < 1500 {
		us = 1500
	}
	return time.Duration(us) * time.Microsecond
}

func (p *callPersona) initialRotationInterval() time.Duration {
	p.ensureInit()
	return time.Duration(p.rotationBaseMin+randRange(0, p.rotationJitterMin)) * time.Minute
}

func (p *callPersona) nextRotationInterval(jitterByte byte) time.Duration {
	p.ensureInit()
	j := int(jitterByte) % (p.rotationJitterMin + 1)
	return time.Duration(p.rotationBaseMin+j) * time.Minute
}

// rtpMediaState holds synchronized RTP/SRTP stream state (SSRCs, sequence numbers,
// frame-paced 90kHz VP8 timestamps, 48kHz Opus timestamps, per-SSRC RTCP counters,
// and Transport-CC receive samples) shared between ServerPacketConn sessions and ClientPacketConn.
type rtpMediaState struct {
	persona         callPersona
	videoSSRC       uint32
	audioSSRC       uint32
	absTimeOffsetNs int64
	videoExtSeq     uint64 // (roc << 16) | seq16
	audioExtSeq     uint64 // (roc << 16) | seq16
	videoTS         uint32
	audioTS         uint32
	videoFrameID    uint32
	transportCCSeq  uint32 // RFC 8888 transport sequence counter (starts at 1 like Chrome libwebrtc)
	fragSeq         uint32 // Fragment ID counter for VP8 datagram splitting
	fragReasm       rtpFragReassembler
	srtcpIndex      uint32

	txVideoPackets uint32
	txVideoOctets  uint32
	txAudioPackets uint32
	txAudioOctets  uint32
	peerVideo      peerStreamStats
	peerAudio      peerStreamStats
	cname          [16]byte

	twccMu      sync.Mutex
	twccSamples []twccSample
	twccFbCount uint32

	videoMu          sync.Mutex
	videoClockBaseNs int64
	videoClockTicks  uint64
	lastVideoFrameNs int64
	lastVideoTSNano  int64
	lastVideoPktNs   int64
	videoCoverLevel  int32 // 0=normal, 1=moderate rx (>=1 Mbps), 2=heavy rx (>=4 Mbps)
	frameClosed      bool
	videoBurstFrame  bool
	frameSlices      uint16
	frameSliceCap    uint16

	audioMu            sync.Mutex
	lastAudioFrameNs   int64
	lastAudioTSNano    int64
	lastCachedAudioTS  uint32
	lastCachedAudioLvl byte
	speechActive       bool
	speechFramesLeft   int
	speechDBov         int
	syllableTargetDBov int
	syllableFramesLeft int
	vbrKeepaliveLen    int
}

const cnameAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// rotate generates fresh random SSRCs, sequence offsets, CNAME, and speech state for session creation or rotation.
func (m *rtpMediaState) rotate() {
	var ssrcBytes [8]byte
	_, _ = rand.Read(ssrcBytes[:])
	var seqBytes [4]byte
	_, _ = rand.Read(seqBytes[:])
	var tsBytes [8]byte
	_, _ = rand.Read(tsBytes[:])
	var cnameRand [16]byte
	_, _ = rand.Read(cnameRand[:])
	var skewBytes [8]byte
	_, _ = rand.Read(skewBytes[:])

	// Give each peer an independent NTP clock phase for abs-send-time (clock skew).
	skewSec := int64(binary.BigEndian.Uint32(skewBytes[0:4])%3000) - 1500
	skewSub := int64(binary.BigEndian.Uint32(skewBytes[4:8])%1_000_000_000) - 500_000_000
	atomic.StoreInt64(&m.absTimeOffsetNs, skewSec*1_000_000_000+skewSub)

	atomic.StoreUint32(&m.videoSSRC, binary.BigEndian.Uint32(ssrcBytes[0:4]))
	atomic.StoreUint32(&m.audioSSRC, binary.BigEndian.Uint32(ssrcBytes[4:8]))
	atomic.StoreUint64(&m.videoExtSeq, uint64(binary.BigEndian.Uint16(seqBytes[0:2])&0x7FFF))
	atomic.StoreUint64(&m.audioExtSeq, uint64(binary.BigEndian.Uint16(seqBytes[2:4])&0x7FFF))
	atomic.StoreUint32(&m.videoTS, binary.BigEndian.Uint32(tsBytes[0:4]))
	atomic.StoreUint32(&m.audioTS, binary.BigEndian.Uint32(tsBytes[4:8]))
	atomic.StoreUint32(&m.transportCCSeq, 0)
	atomic.StoreUint32(&m.srtcpIndex, 0)
	atomic.StoreUint32(&m.txVideoPackets, 0)
	atomic.StoreUint32(&m.txVideoOctets, 0)
	atomic.StoreUint32(&m.txAudioPackets, 0)
	atomic.StoreUint32(&m.txAudioOctets, 0)
	atomic.StoreUint32(&m.twccFbCount, 0)
	m.peerVideo.reset()
	m.peerAudio.reset()

	m.twccMu.Lock()
	m.twccSamples = nil
	m.twccMu.Unlock()

	m.videoMu.Lock()
	m.videoClockBaseNs = 0
	m.videoClockTicks = 0
	m.lastVideoFrameNs = 0
	m.lastVideoTSNano = 0
	m.lastVideoPktNs = 0
	m.frameClosed = false
	m.videoBurstFrame = false
	m.frameSlices = 0
	m.frameSliceCap = uint16(randRange(36, 60))
	for i := range m.cname {
		m.cname[i] = cnameAlphabet[int(cnameRand[i])%len(cnameAlphabet)]
	}
	m.videoMu.Unlock()

	m.persona.ensureInit()
	m.audioMu.Lock()
	m.lastAudioFrameNs = 0
	m.lastAudioTSNano = 0
	m.lastCachedAudioTS = 0
	m.lastCachedAudioLvl = 0
	m.speechActive = randBoolPct(m.persona.speechActivePct)
	if m.speechActive {
		m.speechFramesLeft = randRange(m.persona.speechFramesMin, m.persona.speechFramesMax)
		m.speechDBov = randRange(m.persona.activeDBovMin+4, m.persona.activeDBovMax-6)
		m.syllableTargetDBov = randRange(m.persona.activeDBovMin, m.persona.activeDBovMax-8)
		m.vbrKeepaliveLen = randRange(m.persona.vbrSpeechMin+6, m.persona.vbrSpeechMax-20)
	} else {
		m.speechFramesLeft = randRange(m.persona.pauseFramesMin, m.persona.pauseFramesMax)
		m.speechDBov = randRange(m.persona.noiseDBovMin+2, m.persona.noiseDBovMax-2)
		m.syllableTargetDBov = randRange(m.persona.activeDBovMin+2, m.persona.activeDBovMax-6)
		m.vbrKeepaliveLen = randRange(m.persona.vbrNoiseMin+2, m.persona.vbrNoiseMax-2)
	}
	m.syllableFramesLeft = randRange(m.persona.syllableFramesMin, m.persona.syllableFramesMax)
	m.audioMu.Unlock()
}

func nextSeqAndROC(counter *uint64) (roc uint32, seq uint16) {
	v := atomic.AddUint64(counter, 1)
	return uint32((v >> 16) & 0xFFFFFFFF), uint16(v & 0xFFFF)
}

func (m *rtpMediaState) resetROCsForNewKeys() {
	resetCounter := func(counter *uint64) {
		for {
			cur := atomic.LoadUint64(counter)
			seq16 := uint16(cur & 0xFFFF)
			var next uint64
			if seq16 != 0xFFFF {
				next = uint64(seq16)
			}
			if atomic.CompareAndSwapUint64(counter, cur, next) {
				return
			}
		}
	}
	resetCounter(&m.videoExtSeq)
	resetCounter(&m.audioExtSeq)
	atomic.StoreUint32(&m.srtcpIndex, 0)
}

func (m *rtpMediaState) isFrameClosed() bool {
	m.videoMu.Lock()
	defer m.videoMu.Unlock()
	return m.frameClosed
}

func (m *rtpMediaState) nextVideoFrame(now time.Time, payloadLen int, explicitMarker *bool, explicitSameTS bool, isKeepalive bool) (roc uint32, seq uint16, ts uint32, frameID uint8, marker bool, isContinuation bool) {
	roc, seq = nextSeqAndROC(&m.videoExtSeq)
	nowNs := now.UnixNano()

	m.videoMu.Lock()
	defer m.videoMu.Unlock()

	if explicitMarker != nil {
		m.lastVideoPktNs = nowNs
		m.videoBurstFrame = false
		if explicitSameTS {
			ts = atomic.LoadUint32(&m.videoTS)
			frameID = uint8(atomic.LoadUint32(&m.videoFrameID) & 0x7F)
			m.frameClosed = *explicitMarker
			return roc, seq, ts, frameID, *explicitMarker, true
		}
		var ticks uint32 = 3000
		if m.lastVideoFrameNs != 0 && nowNs > m.lastVideoFrameNs {
			elapsed := nowNs - m.lastVideoFrameNs
			if elapsed >= int64(12*time.Millisecond) {
				ticks = uint32((uint64(elapsed)*90000 + 500_000_000) / 1_000_000_000)
				if ticks < 1500 {
					ticks = 1500
				}
			}
		}
		if m.videoClockBaseNs == 0 {
			m.videoClockBaseNs = nowNs
		}
		m.videoClockTicks += uint64(ticks)
		m.lastVideoFrameNs = nowNs
		m.lastVideoTSNano = nowNs
		ts = atomic.AddUint32(&m.videoTS, ticks)
		frameID = uint8(atomic.AddUint32(&m.videoFrameID, 1) & 0x7F)
		m.frameSlices = 1
		m.frameSliceCap = uint16(randRange(24, 38))
		m.frameClosed = *explicitMarker
		return roc, seq, ts, frameID, *explicitMarker, false
	}

	if m.lastVideoFrameNs == 0 {
		m.videoClockBaseNs = nowNs
		m.videoClockTicks = 3000
		m.lastVideoFrameNs = nowNs
		m.lastVideoTSNano = nowNs
		m.lastVideoPktNs = nowNs
		ts = atomic.AddUint32(&m.videoTS, 3000)
		frameID = uint8(atomic.AddUint32(&m.videoFrameID, 1) & 0x7F)
		m.frameSlices = 1
		m.frameSliceCap = uint16(randRange(24, 38))
		m.videoBurstFrame = false
		m.frameClosed = isKeepalive
		return roc, seq, ts, frameID, isKeepalive, false
	}

	dtSincePrev := nowNs - m.lastVideoPktNs
	_ = dtSincePrev
	m.lastVideoPktNs = nowNs

	elapsed := nowNs - m.lastVideoFrameNs
	if elapsed < 0 {
		elapsed = 0
	}

	// Start a new VP8 frame on idle keepalive, after >=25ms (~30-40fps boundary),
	// or once the previous frame already emitted Marker=1, or when slice cap reached.
	if isKeepalive || elapsed >= int64(25*time.Millisecond) || m.frameClosed || m.frameSlices >= m.frameSliceCap {
		if m.videoClockBaseNs == 0 {
			m.videoClockBaseNs = m.lastVideoFrameNs
		}
		wallTotalNs := nowNs - m.videoClockBaseNs
		if wallTotalNs < 0 {
			wallTotalNs = 0
		}
		expectedTotalTicks := (uint64(wallTotalNs)*90000+500_000_000)/1_000_000_000 + 3000
		var ticks uint32 = 1500
		if expectedTotalTicks > m.videoClockTicks {
			diff := uint32(expectedTotalTicks - m.videoClockTicks)
			if diff > ticks {
				ticks = diff
			}
		}
		m.videoClockTicks += uint64(ticks)
		m.lastVideoFrameNs = nowNs
		m.lastVideoTSNano = nowNs
		ts = atomic.AddUint32(&m.videoTS, ticks)
		frameID = uint8(atomic.AddUint32(&m.videoFrameID, 1) & 0x7F)
		m.frameSlices = 1
		m.frameSliceCap = uint16(randRange(24, 38))
		m.videoBurstFrame = false
		m.frameClosed = isKeepalive
		return roc, seq, ts, frameID, isKeepalive, false
	}

	// Same frame window (<25ms): emit VP8 continuation slice (S=0) at constant RTP timestamp.
	m.frameSlices++
	ts = atomic.LoadUint32(&m.videoTS)
	frameID = uint8(atomic.LoadUint32(&m.videoFrameID) & 0x7F)
	if m.frameSliceCap == 0 {
		m.frameSliceCap = uint16(randRange(24, 38))
	}
	shouldClose := m.frameSlices >= m.frameSliceCap || elapsed >= int64(24*time.Millisecond)
	if shouldClose {
		m.frameClosed = true
		marker = true
	}
	return roc, seq, ts, frameID, marker, true
}

func (m *rtpMediaState) nextVideoKeepaliveLen() int {
	switch atomic.LoadInt32(&m.videoCoverLevel) {
	case 2:
		// Heavy incoming stream: larger static VP8 frames while staying < 689B on wire.
		if randBoolPct(45) {
			return randRange(460, 638)
		}
		return randRange(280, 480)
	case 1:
		// Moderate incoming stream: slightly richer reverse VP8 frames.
		if randBoolPct(25) {
			return randRange(420, 638)
		}
		return randRange(220, 420)
	default:
		// Compact static VP8 interframe keepalives (~92%) with occasional (~8%) refresh frames
		if randBoolPct(8) {
			return randRange(380, 638)
		}
		return randRange(145, 360)
	}
}

func (m *rtpMediaState) nextAudioMeta(now time.Time, payloadLen int) (roc uint32, seq uint16, ts uint32, levelByte byte, keepaliveLen int) {
	roc, seq = nextSeqAndROC(&m.audioExtSeq)
	nowNs := now.UnixNano()

	m.audioMu.Lock()
	defer m.audioMu.Unlock()

	if m.lastAudioFrameNs == 0 {
		m.lastAudioFrameNs = nowNs
		m.lastAudioTSNano = nowNs
		ts = atomic.AddUint32(&m.audioTS, 960)
	} else {
		elapsed := nowNs - m.lastAudioFrameNs
		if elapsed < 0 {
			elapsed = 0
		}

		if elapsed >= 2*audioFrameDurationNs {
			frames := elapsed / audioFrameDurationNs
			var ticks uint32
			if frames > 1500 {
				ticks = uint32((uint64(elapsed) * 48000) / 1_000_000_000)
				m.lastAudioFrameNs = nowNs
			} else {
				ticks = uint32(frames * 960)
				m.lastAudioFrameNs += frames * audioFrameDurationNs
			}
			m.lastAudioTSNano = m.lastAudioFrameNs
			ts = atomic.AddUint32(&m.audioTS, ticks)
		} else if elapsed >= int64(16*time.Millisecond) {
			m.lastAudioFrameNs += audioFrameDurationNs
			m.lastAudioTSNano = m.lastAudioFrameNs
			ts = atomic.AddUint32(&m.audioTS, 960)
		} else {
			// Sub-20ms QUIC burst (<250B ACKs): keep audioTS anchored to the current 20ms frame
			// without advancing 960 ticks per packet so audio RTP TS never drifts ahead of NTP.
			ts = atomic.LoadUint32(&m.audioTS)
		}
	}

	m.persona.ensureInit()

	// Larger Opus payloads (>18B) always carry active media/data and never DTX silence (VAD=0).
	if payloadLen > 18 {
		if !m.speechActive {
			m.speechActive = true
			m.speechFramesLeft = randRange(m.persona.speechFramesMin, m.persona.speechFramesMax)
			m.syllableFramesLeft = randRange(m.persona.syllableFramesMin, m.persona.syllableFramesMax)
		} else {
			m.speechFramesLeft--
			if m.speechFramesLeft <= 0 {
				m.speechFramesLeft = randRange(m.persona.speechFramesMin, m.persona.speechFramesMax)
			}
		}
		clamped := payloadLen
		if clamped < 20 {
			clamped = 20
		} else if clamped > 140 {
			clamped = 140
		}
		targetDBov := 40 - ((clamped - 20) * 20 / 120) + randRange(-3, 3)
		if targetDBov < m.persona.activeDBovMin {
			targetDBov = m.persona.activeDBovMin
		} else if targetDBov > m.persona.activeDBovMax {
			targetDBov = m.persona.activeDBovMax
		}
		m.speechDBov = targetDBov
		m.syllableTargetDBov = targetDBov
		m.vbrKeepaliveLen = clamped
		if m.vbrKeepaliveLen < m.persona.vbrSpeechMin {
			m.vbrKeepaliveLen = m.persona.vbrSpeechMin
		} else if m.vbrKeepaliveLen > m.persona.vbrSpeechMax {
			m.vbrKeepaliveLen = m.persona.vbrSpeechMax
		}
		levelByte = 0x80 | byte(m.speechDBov)
		return roc, seq, ts, levelByte, 0
	}

	hasPayload := payloadLen > 0

	// Organic Markov talkspurt / syllable envelope + correlated Opus VBR packet lengths
	// for idle DTX/comfort-noise keepalives and tiny (<=18B) payloads.
	m.speechFramesLeft--
	if m.speechFramesLeft <= 0 {
		m.speechActive = !m.speechActive
		if m.speechActive {
			m.speechFramesLeft = randRange(m.persona.speechFramesMin, m.persona.speechFramesMax)
			m.syllableTargetDBov = randRange(m.persona.activeDBovMin+2, m.persona.activeDBovMax-6)
			m.syllableFramesLeft = randRange(m.persona.syllableFramesMin, m.persona.syllableFramesMax)
			m.speechDBov = randRange(m.persona.activeDBovMin+10, m.persona.activeDBovMax-2)
			m.vbrKeepaliveLen = randRange(m.persona.vbrSpeechMin+6, m.persona.vbrSpeechMax-30)
		} else {
			m.speechFramesLeft = randRange(m.persona.pauseFramesMin, m.persona.pauseFramesMax)
			m.speechDBov = randRange(m.persona.noiseDBovMin+2, m.persona.noiseDBovMax-2)
			m.vbrKeepaliveLen = randRange(m.persona.vbrNoiseMin, m.persona.vbrNoiseMax-2)
		}
	}

	if m.speechActive {
		m.syllableFramesLeft--
		if m.syllableFramesLeft <= 0 {
			m.syllableTargetDBov = randRange(m.persona.activeDBovMin+1, m.persona.activeDBovMax-5)
			m.syllableFramesLeft = randRange(m.persona.syllableFramesMin, m.persona.syllableFramesMax)
		}
		target := m.syllableTargetDBov
		if m.speechFramesLeft <= 2 {
			target += 6 // natural phrase fade-out
		}
		delta := target - m.speechDBov
		if delta > 3 {
			delta = 3
		} else if delta < -3 {
			delta = -3
		}
		m.speechDBov += delta + randRange(-2, 2)
		if m.speechDBov < m.persona.activeDBovMin {
			m.speechDBov = m.persona.activeDBovMin
		} else if m.speechDBov > m.persona.activeDBovMax {
			m.speechDBov = m.persona.activeDBovMax
		}
		levelByte = 0x80 | byte(m.speechDBov)

		if !hasPayload {
			// Broaden natural VBR speech payload sizes so tunneled frames blend in
			energyLen := 40 + (m.persona.activeDBovMax-m.speechDBov)*2 + randRange(-6, 10)
			lenStep := (energyLen - m.vbrKeepaliveLen) / 2
			m.vbrKeepaliveLen += lenStep + randRange(-8, 9)
			if m.vbrKeepaliveLen < m.persona.vbrSpeechMin {
				m.vbrKeepaliveLen = m.persona.vbrSpeechMin
			} else if m.vbrKeepaliveLen > m.persona.vbrSpeechMax {
				m.vbrKeepaliveLen = m.persona.vbrSpeechMax
			}
			keepaliveLen = m.vbrKeepaliveLen
		}
	} else {
		m.speechDBov += randRange(-2, 2)
		if m.speechDBov < m.persona.noiseDBovMin {
			m.speechDBov = m.persona.noiseDBovMin
		} else if m.speechDBov > m.persona.noiseDBovMax {
			m.speechDBov = m.persona.noiseDBovMax
		}
		levelByte = byte(m.speechDBov) // VAD=0
		if !hasPayload {
			m.vbrKeepaliveLen += randRange(-3, 3)
			if m.vbrKeepaliveLen < m.persona.vbrNoiseMin {
				m.vbrKeepaliveLen = m.persona.vbrNoiseMin
			} else if m.vbrKeepaliveLen > m.persona.vbrNoiseMax {
				m.vbrKeepaliveLen = m.persona.vbrNoiseMax
			}
			keepaliveLen = m.vbrKeepaliveLen
		}
	}
	return roc, seq, ts, levelByte, keepaliveLen
}

func extractWireTCC(raw []byte) (uint16, bool) {
	if len(raw) < rtpHeaderLen+4 || (raw[0]&rtpFlagExtension) == 0 {
		return 0, false
	}
	if binary.BigEndian.Uint16(raw[rtpHeaderLen:rtpHeaderLen+2]) != rtpExtProfileOneByte {
		return 0, false
	}
	extWords := int(binary.BigEndian.Uint16(raw[rtpHeaderLen+2 : rtpHeaderLen+4]))
	extEnd := rtpHeaderLen + 4 + extWords*4
	if extEnd > len(raw) {
		extEnd = len(raw)
	}
	for off := rtpHeaderLen + 4; off < extEnd; {
		if raw[off] == 0 {
			off++
			continue
		}
		id := raw[off] >> 4
		l := int(raw[off]&0x0F) + 1
		off++
		if id == 0x0F || off+l > extEnd {
			break
		}
		if id == 2 && l == 2 {
			return binary.BigEndian.Uint16(raw[off : off+2]), true
		}
		off += l
	}
	return 0, false
}

func (m *rtpMediaState) recordIncomingSR(senderSSRC uint32, ntpMSW uint32, ntpLSW uint32, now time.Time) {
	lsr := ((ntpMSW & 0xFFFF) << 16) | (ntpLSW >> 16)
	recvNs := now.UnixNano()
	audioSSRC := atomic.LoadUint32(&m.peerAudio.ssrc)
	videoSSRC := atomic.LoadUint32(&m.peerVideo.ssrc)
	switch {
	case senderSSRC != 0 && senderSSRC == audioSSRC:
		m.peerAudio.setSR(lsr, recvNs)
	case senderSSRC != 0 && senderSSRC == videoSSRC:
		m.peerVideo.setSR(lsr, recvNs)
	default:
		if senderSSRC != audioSSRC {
			m.peerVideo.setSR(lsr, recvNs)
		}
		if senderSSRC != videoSSRC {
			m.peerAudio.setSR(lsr, recvNs)
		}
	}
}

func (m *rtpMediaState) recordPeerRTP(ssrc uint32, seq uint16, rtpTS uint32, isVideo bool, raw []byte, now time.Time) int {
	arrivalNs := now.UnixNano()
	if isVideo {
		m.peerVideo.recordRTP(ssrc, seq, rtpTS, arrivalNs, 90000)
	} else {
		m.peerAudio.recordRTP(ssrc, seq, rtpTS, arrivalNs, 48000)
	}
	if tcc, ok := extractWireTCC(raw); ok {
		m.twccMu.Lock()
		if len(m.twccSamples) >= 512 {
			copy(m.twccSamples, m.twccSamples[len(m.twccSamples)-256:])
			m.twccSamples = m.twccSamples[:256]
		}
		m.twccSamples = append(m.twccSamples, twccSample{seq: tcc, recvNs: now.UnixNano()})
		n := len(m.twccSamples)
		m.twccMu.Unlock()
		return n
	}
	return m.twccSampleCount()
}

func (m *rtpMediaState) twccSampleCount() int {
	m.twccMu.Lock()
	n := len(m.twccSamples)
	m.twccMu.Unlock()
	return n
}

func (m *rtpMediaState) hasTWCCSamples() bool {
	return m.twccSampleCount() > 0
}

func (m *rtpMediaState) drainTWCCSamples(maxCount int) []twccSample {
	m.twccMu.Lock()
	defer m.twccMu.Unlock()
	if len(m.twccSamples) == 0 {
		return nil
	}
	take := len(m.twccSamples)
	if take > maxCount {
		take = maxCount
	}
	out := make([]twccSample, take)
	copy(out, m.twccSamples[:take])
	remaining := copy(m.twccSamples, m.twccSamples[take:])
	m.twccSamples = m.twccSamples[:remaining]
	return out
}

func handleIncomingSRTCP(media *rtpMediaState, raw []byte, now time.Time, rx, prevRx *srtpContext, prevUntilNs int64) (uint32, bool) {
	senderSSRC := binary.BigEndian.Uint32(raw[4:8])
	plain, _, _, ok := decryptSRTCPCompoundWithCiphers(raw, rx, prevRx, now.UnixNano(), prevUntilNs)
	if !ok {
		return 0, false
	}
	if len(plain) >= 20 && plain[1] == PayloadTypeRTCPSR {
		ntpMSW := binary.BigEndian.Uint32(plain[8:12])
		ntpLSW := binary.BigEndian.Uint32(plain[12:16])
		media.recordIncomingSR(senderSSRC, ntpMSW, ntpLSW, now)
	}
	return senderSSRC, true
}

func (m *rtpMediaState) lastAudioTimeNs() int64 {
	m.audioMu.Lock()
	v := m.lastAudioFrameNs
	m.audioMu.Unlock()
	return v
}

func nowOrDefault(fn func() time.Time) time.Time {
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// absSendTime24 returns the RFC 5450 24-bit NTP 6.18 fixed-point timestamp (2^-18s resolution)
// shifted by a per-session clock offset so client and server do not leak synchronized host clocks.
func absSendTime24(t time.Time, offsetNs int64) uint32 {
	t = t.Add(time.Duration(offsetNs))
	sec := uint64(t.Unix()) + ntpUnixEpochOffset
	nsec := uint64(t.Nanosecond())
	frac := (nsec << 18) / 1_000_000_000
	return uint32(((sec & 0x3F) << 18) | (frac & 0x3FFFF))
}

// wrapMediaRTPWithCipher encodes payload into an RFC 7714 AEAD AES-128-GCM SRTP packet
// using the negotiated DTLS-SRTP session context tx.
func wrapMediaRTPWithCipher(out []byte, payload []byte, media *rtpMediaState, now time.Time, forceAudio bool, explicitSameTS bool, explicitMarker *bool, tx *srtpContext) int {
	return wrapMediaPacketWithCipher(out, payload, media, now, forceAudio, explicitSameTS, explicitMarker, false, tx)
}

func wrapMediaPacketWithCipher(out []byte, payload []byte, media *rtpMediaState, now time.Time, forceAudio bool, explicitSameTS bool, explicitMarker *bool, videoKeepalive bool, tx *srtpContext) int {
	return wrapMediaPacketWithMeta(out, payload, media, now, forceAudio, explicitSameTS, explicitMarker, videoKeepalive, nil, tx)
}

func wrapMediaPacketWithMeta(out []byte, payload []byte, media *rtpMediaState, now time.Time, forceAudio bool, explicitSameTS bool, explicitMarker *bool, videoKeepalive bool, fragMeta *[2]byte, tx *srtpContext) int {
	if tx == nil || tx.cipher == nil || len(payload) > len(out)-64 {
		return 0
	}
	var roc uint32
	var seq uint16
	var ts uint32
	var ssrc uint32
	var headerExtLen int
	var mediaPayloadOffset int
	var totalLen int

	out[0] = 0x80 | rtpFlagExtension // V=2, Extension=1 (0x90), P=0 by default

	// RFC 8888 Transport-wide Sequence Number decoupled from RTP seq
	tcc := uint16(atomic.AddUint32(&media.transportCCSeq, 1))

	nowNs := now.UnixNano()
	isSmallPayload := !forceAudio && len(payload) > 0 && len(payload) < 250
	audioAvailable := forceAudio || (isSmallPayload && (media.lastAudioTimeNs() == 0 || nowNs-media.lastAudioTimeNs() >= int64(18*time.Millisecond)))

	isVideo := videoKeepalive || explicitMarker != nil || (!audioAvailable && len(payload) > 0) || (!forceAudio && len(payload) >= 250)
	if isVideo {
		var frameID uint8
		var marker, isContinuation bool
		isKeepalive := videoKeepalive && explicitMarker == nil && len(payload) == 0
		roc, seq, ts, frameID, marker, isContinuation = media.nextVideoFrame(now, len(payload), explicitMarker, explicitSameTS, isKeepalive)
		ssrc = atomic.LoadUint32(&media.videoSSRC)

		if marker {
			out[1] = PayloadTypeVP8Video | 0x80 // Marker bit = 1 (0xE0)
		} else {
			out[1] = PayloadTypeVP8Video // Marker bit = 0 (0x60)
		}

		binary.BigEndian.PutUint16(out[2:4], seq)
		binary.BigEndian.PutUint32(out[4:8], ts)
		binary.BigEndian.PutUint32(out[8:12], ssrc)

		// RFC 5285 One-Byte Header Extensions for Video with RFC 8843 BUNDLE MID (16 bytes at offset 12..28):
		binary.BigEndian.PutUint16(out[12:14], rtpExtProfileOneByte)
		binary.BigEndian.PutUint16(out[14:16], 3)
		// ID=2, len=1 (2B): RFC 8888 Transport-wide Sequence Number
		out[16] = 0x21
		binary.BigEndian.PutUint16(out[17:19], tcc)
		// ID=3, len=2 (3B): RFC 5450 / WebRTC Absolute Send Time (24-bit NTP 6.18 synchronized to peer clock)
		absTS := absSendTime24(now, atomic.LoadInt64(&media.absTimeOffsetNs))
		out[19] = 0x32
		out[20] = byte(absTS >> 16)
		out[21] = byte(absTS >> 8)
		out[22] = byte(absTS)
		// ID=4, len=0 (1B): RFC 8843 BUNDLE Media Stream Identification (MID="1" for video track)
		out[23] = 0x40
		out[24] = '1'
		out[25] = 0x00 // padding to 32-bit boundary
		out[26] = 0x00
		out[27] = 0x00

		headerExtLen = rtpHeaderLen + 16 // 28 bytes
		if isContinuation {
			out[28] = vp8ContinuationByte // S=0 continuation slice
		} else {
			out[28] = vp8DescriptorByte // S=1 start of partition
		}
		out[30] = frameID

		if isKeepalive {
			// Temporal static VP8 keepalive frame (I=1, T=1) inside encrypted plaintext -> 0-byte leak on unwrap
			out[29] = vp8KeepaliveXByte
			out[31] = byte(randIntn(4) << 6)
			mediaPayloadOffset = 28 + 4
			kvLen := media.nextVideoKeepaliveLen()
			if mediaPayloadOffset+kvLen+16 > len(out) {
				kvLen = 160
			}
			fillJunk(out[mediaPayloadOffset:mediaPayloadOffset+kvLen], seq, ts)
			totalLen = mediaPayloadOffset + kvLen
		} else if fragMeta != nil {
			out[29] = vp8FragXByte
			out[31] = fragMeta[0]
			out[32] = fragMeta[1]
			mediaPayloadOffset = 28 + 3 + rtpFragHeaderLen
			copy(out[mediaPayloadOffset:], payload)
			totalLen = mediaPayloadOffset + len(payload)
			// Add bounded RFC 3550 padding on fragmented slices so total wire
			// lengths do not sum neatly to the original QUIC datagram MTU, while
			// keeping every packet strictly within the cellular size ceiling.
			maxPad := maxRTPFragPayload - 1 - len(payload)
			if maxPad > 48 {
				maxPad = 48
			}
			if maxPad > 0 && totalLen+maxPad+16 <= len(out) && randBoolPct(60) {
				padLen := randRange(1, maxPad)
				fillJunk(out[totalLen:totalLen+padLen], seq, ts)
				out[totalLen+padLen-1] = byte(padLen)
				totalLen += padLen
				out[0] |= rtpFlagPadding
			}
		} else {
			out[29] = vp8DataXByte
			mediaPayloadOffset = 28 + 3
			copy(out[mediaPayloadOffset:], payload)
			totalLen = mediaPayloadOffset + len(payload)
		}
		payloadOctets := uint32(totalLen - headerExtLen)
		return finishWrappedRTP(out, headerExtLen, totalLen, payloadOctets, ssrc, roc, seq, media, true, tx)
	}

	var levelByte byte
	var keepaliveLen int
	roc, seq, ts, levelByte, keepaliveLen = media.nextAudioMeta(now, len(payload))
	ssrc = atomic.LoadUint32(&media.audioSSRC)

	out[1] = PayloadTypeOpus // Audio (Marker=0)
	binary.BigEndian.PutUint16(out[2:4], seq)
	binary.BigEndian.PutUint32(out[4:8], ts)
	binary.BigEndian.PutUint32(out[8:12], ssrc)

	// RFC 5285 One-Byte Header Extensions for Audio with RFC 8843 BUNDLE MID (12 bytes at offset 12..24):
	binary.BigEndian.PutUint16(out[12:14], rtpExtProfileOneByte)
	binary.BigEndian.PutUint16(out[14:16], 2)
	// ID=1, len=0 (1B): RFC 6464 Audio Level (organic speech/DTX envelope)
	out[16] = 0x10
	out[17] = levelByte
	// ID=2, len=1 (2B): RFC 8888 Transport-wide Sequence Number
	out[18] = 0x21
	binary.BigEndian.PutUint16(out[19:21], tcc)
	// ID=4, len=0 (1B): RFC 8843 BUNDLE Media Stream Identification (MID="0" for audio track)
	out[21] = 0x40
	out[22] = '0'
	out[23] = 0x00 // padding to 32-bit boundary

	headerExtLen = rtpHeaderLen + 12 // 24 bytes
	mediaPayloadOffset = 24 + 1

	var payloadOctets uint32
	if len(payload) == 0 {
		// Carry variable-size VBR comfort-noise/keepalive purely inside encrypted Opus payload (P=false like Chrome)
		out[24] = opusKeepaliveTOCByte
		if mediaPayloadOffset+keepaliveLen+16 > len(out) {
			keepaliveLen = 16
		}
		fillJunk(out[mediaPayloadOffset:mediaPayloadOffset+keepaliveLen], seq, ts)
		totalLen = mediaPayloadOffset + keepaliveLen
		payloadOctets = uint32(totalLen - headerExtLen)
	} else {
		out[24] = opusTOCByte
		copy(out[mediaPayloadOffset:], payload)
		totalLen = mediaPayloadOffset + len(payload)
		payloadOctets = uint32(totalLen - headerExtLen)
	}
	return finishWrappedRTP(out, headerExtLen, totalLen, payloadOctets, ssrc, roc, seq, media, false, tx)
}

func finishWrappedRTP(out []byte, headerExtLen, totalLen int, payloadOctets uint32, ssrc uint32, roc uint32, seq uint16, media *rtpMediaState, isVideo bool, tx *srtpContext) int {
	if tx == nil || tx.cipher == nil {
		return 0
	}
	plaintext := out[headerExtLen:totalLen]
	aad := out[:headerExtLen]
	sealed := tx.cipher.encrypt(out[headerExtLen:headerExtLen], plaintext, aad, ssrc, roc, seq)

	if isVideo {
		atomic.AddUint32(&media.txVideoPackets, 1)
		atomic.AddUint32(&media.txVideoOctets, payloadOctets)
	} else {
		atomic.AddUint32(&media.txAudioPackets, 1)
		atomic.AddUint32(&media.txAudioOctets, payloadOctets)
	}
	return headerExtLen + len(sealed)
}

// unwrapRTPPacketWithMetaCiphers decrypts and strips RTP/SRTP framing, header extensions, RFC 3550 padding,
// and Opus/VP8 descriptors using the active (or grace-window previous) DTLS-SRTP receive context.
func unwrapRTPPacketWithMetaCiphers(dst []byte, raw []byte, rx, prevRx *srtpContext, nowNs, prevUntilNs int64) (int, uint32, uint16, bool) {
	return unwrapRTPPacketWithFrag(dst, raw, rx, prevRx, nil, nowNs, prevUntilNs)
}

func unwrapRTPPacketWithFrag(dst []byte, raw []byte, rx, prevRx *srtpContext, frag *rtpFragReassembler, nowNs, prevUntilNs int64) (int, uint32, uint16, bool) {
	if rx == nil {
		return 0, 0, 0, false
	}
	n := len(raw)
	if n < rtpHeaderLen {
		return 0, 0, 0, false
	}

	firstByte := raw[0]
	pt := raw[1] & 0x7F
	seq := binary.BigEndian.Uint16(raw[2:4])
	ssrc := binary.BigEndian.Uint32(raw[8:12])

	extLen := 0
	if (firstByte&rtpFlagExtension) != 0 && n >= rtpHeaderLen+4 {
		if binary.BigEndian.Uint16(raw[rtpHeaderLen:rtpHeaderLen+2]) == rtpExtProfileOneByte {
			extWords := int(binary.BigEndian.Uint16(raw[rtpHeaderLen+2 : rtpHeaderLen+4]))
			extLen = 4 + extWords*4
		}
	}

	payloadStart := rtpHeaderLen + extLen
	if n <= payloadStart+16 {
		return 0, 0, 0, false
	}

	aad := raw[:payloadStart]
	ciphertext := raw[payloadStart:n]
	plainBuf := dst[:0]
	decrypted, err := rx.decryptRTP(plainBuf, ciphertext, aad, ssrc, seq)
	if err != nil && prevRx != nil && nowNs <= prevUntilNs {
		decrypted, err = prevRx.decryptRTP(plainBuf, ciphertext, aad, ssrc, seq)
	}
	if err != nil {
		return 0, 0, 0, false
	}

	plainStart := 0
	plainEnd := len(decrypted)

	// Handle RFC 3550 Padding (P-bit 0x20)
	if (firstByte & rtpFlagPadding) != 0 {
		if plainEnd <= 0 {
			return 0, ssrc, seq, true
		}
		padLen := int(decrypted[plainEnd-1])
		if padLen > 0 && padLen <= plainEnd {
			plainEnd -= padLen
		}
	}

	// Strip Opus TOC (0x78 data / 0xF8 CN keepalive) or VP8 3-byte descriptor (both S=1 Start 0x90 and S=0 Continuation 0x80)
	if pt == PayloadTypeOpus && plainEnd > plainStart {
		if decrypted[plainStart] == opusKeepaliveTOCByte {
			return 0, ssrc, seq, true
		}
		if decrypted[plainStart] == opusTOCByte {
			plainStart++
		}
	} else if (pt == PayloadTypeVP8Video || pt == 96) && plainEnd >= plainStart+3 && (decrypted[plainStart]&0xEF) == vp8ContinuationByte {
		if decrypted[plainStart+1] == vp8KeepaliveXByte {
			return 0, ssrc, seq, true
		}
		if decrypted[plainStart+1] == vp8FragXByte {
			if frag == nil || plainEnd < plainStart+3+rtpFragHeaderLen {
				return 0, ssrc, seq, true
			}
			fragID := decrypted[plainStart+3]
			meta := decrypted[plainStart+4]
			fragIdx := meta >> 4
			fragTotal := meta & 0x0F
			chunk := decrypted[plainStart+3+rtpFragHeaderLen : plainEnd]
			reasmLen, ready := frag.push(dst, fragID, fragIdx, fragTotal, chunk, nowNs)
			if !ready {
				return 0, ssrc, seq, true
			}
			return reasmLen, ssrc, seq, true
		}
		plainStart += 3
	}

	payloadLen := plainEnd - plainStart
	if payloadLen > 0 {
		copy(dst, decrypted[plainStart:plainEnd])
		return payloadLen, ssrc, seq, true
	}
	return 0, ssrc, seq, true
}

const (
	rxCoverWindowNs      = int64(250 * time.Millisecond)
	rxCoverHoldNs        = int64(600 * time.Millisecond)
	rxCoverModerateBytes = int64(32 * 1024)  // ~1 Mbps incoming over 250ms
	rxCoverHeavyBytes    = int64(128 * 1024) // ~4 Mbps incoming over 250ms
)

type mediaSchedule struct {
	persona                callPersona
	lastVideoTxNano        int64
	nextVideoKeepaliveNano int64
	nextRTCPNano           int64
	nextTWCCNano           int64
	lastTWCCSentNano       int64
	rtcpAudioTurn          uint32
	rxWindowStartNano      int64
	rxWindowBytes          int64
	rxCoverUntilNano       int64
	rxCoverLevel           int32
}

// recordRXBytes tracks incoming tunnel throughput in 250ms lock-free windows
// and raises the reverse VP8 cover level during heavy one-way downloads.
func (s *mediaSchedule) recordRXBytes(media *rtpMediaState, n int, nowNs int64) {
	if n <= 0 {
		return
	}
	winStart := atomic.LoadInt64(&s.rxWindowStartNano)
	if winStart == 0 || nowNs-winStart >= rxCoverWindowNs {
		if atomic.CompareAndSwapInt64(&s.rxWindowStartNano, winStart, nowNs) {
			prevBytes := atomic.SwapInt64(&s.rxWindowBytes, int64(n))
			var lvl int32
			sample := prevBytes
			if int64(n) > sample {
				sample = int64(n)
			}
			if sample >= rxCoverHeavyBytes {
				lvl = 2
			} else if sample >= rxCoverModerateBytes {
				lvl = 1
			}
			if lvl > 0 {
				atomic.StoreInt32(&s.rxCoverLevel, lvl)
				atomic.StoreInt64(&s.rxCoverUntilNano, nowNs+rxCoverHoldNs)
				if media != nil {
					atomic.StoreInt32(&media.videoCoverLevel, lvl)
				}
			} else if nowNs >= atomic.LoadInt64(&s.rxCoverUntilNano) {
				atomic.StoreInt32(&s.rxCoverLevel, 0)
				if media != nil {
					atomic.StoreInt32(&media.videoCoverLevel, 0)
				}
			}
			return
		}
	}
	total := atomic.AddInt64(&s.rxWindowBytes, int64(n))
	var lvl int32
	if total >= rxCoverHeavyBytes {
		lvl = 2
	} else if total >= rxCoverModerateBytes {
		lvl = 1
	}
	if lvl > 0 && lvl >= atomic.LoadInt32(&s.rxCoverLevel) {
		atomic.StoreInt32(&s.rxCoverLevel, lvl)
		atomic.StoreInt64(&s.rxCoverUntilNano, nowNs+rxCoverHoldNs)
		if media != nil {
			atomic.StoreInt32(&media.videoCoverLevel, lvl)
		}
	}
}

func (s *mediaSchedule) activeCoverLevel(media *rtpMediaState, nowNs int64) int32 {
	lvl := atomic.LoadInt32(&s.rxCoverLevel)
	if lvl == 0 {
		return 0
	}
	if nowNs >= atomic.LoadInt64(&s.rxCoverUntilNano) {
		atomic.StoreInt32(&s.rxCoverLevel, 0)
		if media != nil {
			atomic.StoreInt32(&media.videoCoverLevel, 0)
		}
		return 0
	}
	return lvl
}

func (s *mediaSchedule) init(nowNano int64) {
	s.persona.ensureInit()
	atomic.StoreInt64(&s.nextVideoKeepaliveNano, nowNano+int64(randRange(s.persona.videoKeepaliveMinMs, s.persona.videoKeepaliveMaxMs))*int64(time.Millisecond))
	atomic.StoreInt64(&s.nextRTCPNano, nowNano+int64(randRange(700, 1450))*int64(time.Millisecond))
	atomic.StoreInt64(&s.nextTWCCNano, nowNano+int64(randRange(180, 320))*int64(time.Millisecond))
}

func (s *mediaSchedule) shouldSendAudioKeepalive(media *rtpMediaState, nowNs int64, isActive bool) bool {
	s.persona.ensureInit()
	minAudioGap := int64(randRange(s.persona.audioGapMinMs, s.persona.audioGapMaxMs)) * int64(time.Millisecond)
	if isActive {
		minAudioGap = int64(19 * time.Millisecond)
	}
	return nowNs-media.lastAudioTimeNs() >= minAudioGap
}

func (s *mediaSchedule) shouldSendVideoKeepalive(nowNs int64, isActive bool) bool {
	s.persona.ensureInit()
	lvl := s.activeCoverLevel(nil, nowNs)
	nextVK := atomic.LoadInt64(&s.nextVideoKeepaliveNano)
	if nextVK == 0 {
		atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, 0, nowNs+int64(randRange(s.persona.videoKeepaliveMinMs, s.persona.videoKeepaliveMaxMs))*int64(time.Millisecond))
		return false
	}
	if nowNs < nextVK {
		return false
	}
	if lvl == 2 {
		lastVid := atomic.LoadInt64(&s.lastVideoTxNano)
		if lastVid != 0 && nowNs-lastVid < int64(28*time.Millisecond) {
			atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, lastVid+int64(randRange(33, 60))*int64(time.Millisecond))
			return false
		}
		return atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, nowNs+int64(randRange(33, 60))*int64(time.Millisecond))
	}
	if lvl == 1 {
		lastVid := atomic.LoadInt64(&s.lastVideoTxNano)
		if lastVid != 0 && nowNs-lastVid < int64(48*time.Millisecond) {
			atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, lastVid+int64(randRange(55, 95))*int64(time.Millisecond))
			return false
		}
		return atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, nowNs+int64(randRange(55, 95))*int64(time.Millisecond))
	}
	if isActive {
		lastVid := atomic.LoadInt64(&s.lastVideoTxNano)
		if lastVid != 0 && nowNs-lastVid < int64(70*time.Millisecond) {
			atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, lastVid+int64(randRange(75, 130))*int64(time.Millisecond))
			return false
		}
		return atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, nowNs+int64(randRange(75, 130))*int64(time.Millisecond))
	}
	return atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, nextVK, nowNs+int64(randRange(s.persona.videoKeepaliveMinMs, s.persona.videoKeepaliveMaxMs))*int64(time.Millisecond))
}

func (s *mediaSchedule) popScheduledControl(media *rtpMediaState, now time.Time, isActive bool, tx *srtpContext) (twccPkt, srPkt []byte) {
	if tx == nil {
		return nil, nil
	}
	nowNs := now.UnixNano()

	nextTWCC := atomic.LoadInt64(&s.nextTWCCNano)
	if nextTWCC == 0 {
		atomic.CompareAndSwapInt64(&s.nextTWCCNano, 0, nowNs+int64(randRange(180, 320))*int64(time.Millisecond))
	} else if nowNs >= nextTWCC {
		twccGap := int64(randRange(800, 1500)) * int64(time.Millisecond)
		if isActive {
			twccGap = int64(randRange(180, 360)) * int64(time.Millisecond)
		}
		if atomic.CompareAndSwapInt64(&s.nextTWCCNano, nextTWCC, nowNs+twccGap) {
			atomic.StoreInt64(&s.lastTWCCSentNano, nowNs)
			twccPkt = buildSRTCPTransportCCFeedback(media, tx)
		}
	}

	nextRTCP := atomic.LoadInt64(&s.nextRTCPNano)
	if nextRTCP == 0 {
		atomic.CompareAndSwapInt64(&s.nextRTCPNano, 0, nowNs+int64(randRange(700, 1450))*int64(time.Millisecond))
		return twccPkt, nil
	}
	if nowNs >= nextRTCP {
		gap := int64(randRange(2200, 3600)) * int64(time.Millisecond)
		if isActive {
			gap = int64(randRange(950, 1850)) * int64(time.Millisecond)
		}
		if atomic.CompareAndSwapInt64(&s.nextRTCPNano, nextRTCP, nowNs+gap) {
			turnAudio := (atomic.AddUint32(&s.rtcpAudioTurn, 1) % 2) == 1
			if !turnAudio && atomic.LoadUint32(&media.txVideoPackets) == 0 {
				turnAudio = true
			}
			srPkt = buildSRTCPCompoundReport(media, now, turnAudio, !turnAudio && randBoolPct(45), tx)
		}
	}
	return twccPkt, srPkt
}

func (s *mediaSchedule) maybeDynamicTWCC(media *rtpMediaState, queued int, nowNs int64, tx *srtpContext) []byte {
	if queued < 16 || tx == nil {
		return nil
	}
	prev := atomic.LoadInt64(&s.lastTWCCSentNano)
	if nowNs-prev < int64(25*time.Millisecond) {
		return nil
	}
	if !atomic.CompareAndSwapInt64(&s.lastTWCCSentNano, prev, nowNs) {
		return nil
	}
	atomic.StoreInt64(&s.nextTWCCNano, nowNs+int64(randRange(120, 240))*int64(time.Millisecond))
	return buildSRTCPTransportCCFeedback(media, tx)
}
