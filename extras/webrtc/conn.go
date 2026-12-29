package webrtc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/dtls/v3/pkg/crypto/signaturehash"
	"github.com/pion/dtls/v3/pkg/protocol/extension"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/stun/v3"
)

const (
	udpBufferSize = 4096
	rtpHeaderLen  = 12

	// WebRTC Dynamic Payload Types (RFC 3551 / RFC 7587 / RFC 7741)
	PayloadTypeVP8Video = 96  // VP8 Video (Large MTU bursts, screen share, camera)
	PayloadTypeRTXVideo = 97  // RTX Video Retransmission
	PayloadTypeOpus     = 111 // Opus Audio (Small keepalive / audio packets)

	// WebRTC Media Framing (RFC 6716 Opus TOC & RFC 7741 VP8 Payload Descriptor)
	opusTOCByte          = 0x78 // RFC 6716 Section 3.1: Real tunnel data carried over Opus track
	opusKeepaliveTOCByte = 0xF8 // RFC 6716 Section 3.1: Config 31 (Fullband 48kHz, 20ms) silent CN/VBR keepalive
	vp8DescriptorByte    = 0x90 // RFC 7741 Section 4.2: Extended control bit X=1, Start partition S=1
	vp8ContinuationByte  = 0x80 // RFC 7741 Section 4.2: Extended control bit X=1, Continuation slice S=0
	vp8DataXByte         = 0x80 // RFC 7741 Section 4.2: I=1 PictureID present (carries tunneled payload)
	vp8KeepaliveXByte    = 0xA0 // RFC 7741 Section 4.2: I=1, T=1 temporal static interframe keepalive (0-byte tunneled payload)

	// Media clock cadence & NTP constants (RFC 3551 / RFC 5450 / RFC 7587)
	videoFrameDurationNs int64  = 33333333   // ~30 fps = 33.333ms (3000 ticks @ 90kHz)
	audioFrameDurationNs int64  = 20000000   // 50 fps = 20.000ms (960 ticks @ 48kHz)
	ntpUnixEpochOffset   uint64 = 2208988800 // Seconds between 1900-01-01 and 1970-01-01

	// RTCP Payload Types (RFC 3550 / RFC 4585)
	PayloadTypeRTCPSR    = 200 // RTCP Sender Report
	PayloadTypeRTCPRR    = 201 // RTCP Receiver Report
	PayloadTypeRTCPSDES  = 202 // RTCP Source Description
	PayloadTypeRTCPBYE   = 203 // RTCP Goodbye
	PayloadTypeRTCPAPP   = 204 // RTCP Application-defined
	PayloadTypeRTCPRTPFB = 205 // RTCP Transport Layer Feedback (NACK / TWCC)
	PayloadTypeRTCPPSFB  = 206 // RTCP Payload-specific Feedback (PLI / REMB)

	// RFC 3550 Section 5.1 RTP Padding Flag (Bit 2 of Byte 0)
	rtpFlagPadding = 0x20

	// RFC 3550 Section 5.1 RTP Extension Flag (Bit 3 of Byte 0)
	rtpFlagExtension = 0x10

	// RFC 5285 One-Byte Header Extension Profile Magic (0xBEDE)
	rtpExtProfileOneByte = 0xBEDE

	// RFC 7983 Demultiplexing boundaries:
	// 0..3     : STUN
	// 20..63   : DTLS
	// 64..127  : QUIC Short Header
	// 128..191 : RTP / SRTP / RTCP (starts with 0x80..0xBF)
	// 192..255 : QUIC Long Header
)

// rawExtension serializes arbitrary TLS/DTLS extensions (such as RFC 8701 GREASE or session_ticket).
type rawExtension struct {
	id   uint16
	data []byte
}

func (r *rawExtension) TypeValue() extension.TypeValue {
	return extension.TypeValue(r.id)
}

func (r *rawExtension) Marshal() ([]byte, error) {
	out := make([]byte, 4+len(r.data))
	binary.BigEndian.PutUint16(out[0:2], r.id)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(r.data)))
	copy(out[4:], r.data)
	return out, nil
}

func (r *rawExtension) Unmarshal(data []byte) error {
	if len(data) < 4 {
		return errors.New("short extension buffer")
	}
	r.id = binary.BigEndian.Uint16(data[0:2])
	extLen := int(binary.BigEndian.Uint16(data[2:4]))
	if len(data) < 4+extLen {
		return errors.New("truncated extension payload")
	}
	r.data = make([]byte, extLen)
	copy(r.data, data[4:4+extLen])
	return nil
}

var greaseValues = [16]uint16{
	0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
	0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
	0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
	0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	val, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		var b [4]byte
		_, _ = rand.Read(b[:])
		return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
	}
	return int(val.Int64())
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	return minVal + randIntn(maxVal-minVal+1)
}

func randBoolPct(pct int) bool {
	return randIntn(100) < pct
}

func pickGREASETuple() (cipherSuite, group, extFirst, extLast uint16) {
	i0 := randIntn(16)
	i1 := (i0 + 1 + randIntn(15)) & 0x0F
	i2 := (i1 + 1 + randIntn(15)) & 0x0F
	i3 := (i2 + 1 + randIntn(15)) & 0x0F
	return greaseValues[i0], greaseValues[i1], greaseValues[i2], greaseValues[i3]
}

// ============================================================================
// Configuration & Per-Credential STUN Secret Derivation
// ============================================================================

const stunSecretDomainLabel = "aetheria-webrtc-stun-v1"

// DeriveSTUNSecret derives a domain-separated STUN short-term integrity secret
// from an Aetheria credential string without changing config or URI schemas.
func DeriveSTUNSecret(authSecret string) string {
	if authSecret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(stunSecretDomainLabel))
	mac.Write([]byte(authSecret))
	return hex.EncodeToString(mac.Sum(nil))
}

// ClientConfig configures WebRTC client obfuscation framing.
type ClientConfig struct {
	STUNSecret      string
	TraceFile       string
	TraceMaxPackets int
}

// ServerConfig configures WebRTC server obfuscation demultiplexing and active-probe defense.
type ServerConfig struct {
	Strict              bool
	STUNSecrets         []string
	STUNSecretsProvider func() []string
}

var (
	errSRTPNotReady = errors.New("webrtc: DTLS-SRTP session keys not established")
	errSRTPReplay   = errors.New("webrtc: replayed or stale SRTP sequence number")
)

// ============================================================================
// RFC 5764 / RFC 7714 DTLS-SRTP AEAD AES-128-GCM Authenticated Encryption & ROC
// ============================================================================

const (
	srtpReplayWindowSize = 2048
	srtpReplayWords      = srtpReplayWindowSize / 64
	maxTrackedSRTPSSRCs  = 64
)

type srtpGCMCipher struct {
	aead cipher.AEAD
	salt [12]byte
}

func newSRTPGCMCipher(masterKey, masterSalt []byte) (*srtpGCMCipher, error) {
	if len(masterKey) != 16 || len(masterSalt) != 12 {
		return nil, fmt.Errorf("webrtc: invalid AES-128-GCM SRTP key/salt length (%d/%d)", len(masterKey), len(masterSalt))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sc := &srtpGCMCipher{aead: aead}
	copy(sc.salt[:], masterSalt)
	return sc, nil
}

func (sc *srtpGCMCipher) computeNonce(ssrc uint32, roc uint32, seq uint16) [12]byte {
	var nonce [12]byte
	copy(nonce[:], sc.salt[:])
	// RFC 7714 Section 8.1: 00 00 || SSRC (bytes 2..5) || ROC (bytes 6..9) || SEQ (bytes 10..11)
	nonce[2] ^= byte(ssrc >> 24)
	nonce[3] ^= byte(ssrc >> 16)
	nonce[4] ^= byte(ssrc >> 8)
	nonce[5] ^= byte(ssrc)
	nonce[6] ^= byte(roc >> 24)
	nonce[7] ^= byte(roc >> 16)
	nonce[8] ^= byte(roc >> 8)
	nonce[9] ^= byte(roc)
	nonce[10] ^= byte(seq >> 8)
	nonce[11] ^= byte(seq)
	return nonce
}

func (sc *srtpGCMCipher) computeSRTCPNonce(ssrc uint32, srtcpIndex uint32) [12]byte {
	idx := srtcpIndex & 0x7FFFFFFF
	var nonce [12]byte
	copy(nonce[:], sc.salt[:])
	// RFC 7714 Section 9.1: 00 00 || SSRC (bytes 2..5) || 00 00 || 0||SRTCPIndex (bytes 8..11)
	nonce[2] ^= byte(ssrc >> 24)
	nonce[3] ^= byte(ssrc >> 16)
	nonce[4] ^= byte(ssrc >> 8)
	nonce[5] ^= byte(ssrc)
	nonce[8] ^= byte(idx >> 24)
	nonce[9] ^= byte(idx >> 16)
	nonce[10] ^= byte(idx >> 8)
	nonce[11] ^= byte(idx)
	return nonce
}

func (sc *srtpGCMCipher) encrypt(dst, plaintext, aad []byte, ssrc uint32, roc uint32, seq uint16) []byte {
	nonce := sc.computeNonce(ssrc, roc, seq)
	return sc.aead.Seal(dst, nonce[:], plaintext, aad)
}

func (sc *srtpGCMCipher) decrypt(dst, ciphertext, aad []byte, ssrc uint32, roc uint32, seq uint16) ([]byte, error) {
	nonce := sc.computeNonce(ssrc, roc, seq)
	return sc.aead.Open(dst, nonce[:], ciphertext, aad)
}

type srtpRXStream struct {
	initialized bool
	highestIdx  uint64
	replayMask  [srtpReplayWords]uint64
}

// estimateSRTPRoc implements RFC 3711 Section 3.3.1 signed 48-bit index estimation.
func estimateSRTPRoc(roc uint32, highestSeq uint16, seq uint16) uint32 {
	v := roc
	if highestSeq < 32768 {
		if int32(seq)-int32(highestSeq) > 32768 {
			if roc > 0 {
				v = roc - 1
			}
		}
	} else {
		if int32(highestSeq)-32768 > int32(seq) {
			v = roc + 1
		}
	}
	return v
}

func (st *srtpRXStream) checkReplay(candidateIdx uint64) bool {
	if !st.initialized || candidateIdx > st.highestIdx {
		return true
	}
	diff := st.highestIdx - candidateIdx
	if diff >= srtpReplayWindowSize {
		return false
	}
	return (st.replayMask[diff/64] & (uint64(1) << (diff % 64))) == 0
}

func (st *srtpRXStream) commitReplay(candidateIdx uint64) {
	if !st.initialized {
		st.initialized = true
		st.highestIdx = candidateIdx
		st.replayMask[0] = 1
		return
	}
	if candidateIdx > st.highestIdx {
		shift := candidateIdx - st.highestIdx
		if shift >= srtpReplayWindowSize {
			st.replayMask = [srtpReplayWords]uint64{}
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			for w := srtpReplayWords - 1; w >= wordShift; w-- {
				src := w - wordShift
				v := st.replayMask[src] << bitShift
				if bitShift != 0 && src > 0 {
					v |= st.replayMask[src-1] >> (64 - bitShift)
				}
				st.replayMask[w] = v
			}
			for w := 0; w < wordShift; w++ {
				st.replayMask[w] = 0
			}
		}
		st.replayMask[0] |= 1
		st.highestIdx = candidateIdx
		return
	}
	diff := st.highestIdx - candidateIdx
	if diff < srtpReplayWindowSize {
		st.replayMask[diff/64] |= uint64(1) << (diff % 64)
	}
}

type srtpContext struct {
	cipher      *srtpGCMCipher
	keyDigest   [32]byte
	rxMu        sync.Mutex
	rxState     map[uint32]*srtpRXStream
	lastUsedSeq []uint32
}

func newSRTPContext(masterKey, masterSalt []byte) (*srtpContext, error) {
	sc, err := newSRTPGCMCipher(masterKey, masterSalt)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(masterKey)
	h.Write(masterSalt)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return &srtpContext{
		cipher:    sc,
		keyDigest: digest,
		rxState:   make(map[uint32]*srtpRXStream),
	}, nil
}

func (sc *srtpContext) decryptRTP(dst, ciphertext, aad []byte, ssrc uint32, seq uint16) ([]byte, error) {
	sc.rxMu.Lock()
	st := sc.rxState[ssrc]
	var candROC uint32
	if st != nil {
		candROC = estimateSRTPRoc(uint32(st.highestIdx>>16), uint16(st.highestIdx), seq)
		candIdx := (uint64(candROC) << 16) | uint64(seq)
		if !st.checkReplay(candIdx) {
			sc.rxMu.Unlock()
			return nil, errSRTPReplay
		}
	}
	sc.rxMu.Unlock()

	plain, err := sc.cipher.decrypt(dst, ciphertext, aad, ssrc, candROC, seq)
	if err != nil {
		return nil, err
	}

	candIdx := (uint64(candROC) << 16) | uint64(seq)
	sc.rxMu.Lock()
	st = sc.rxState[ssrc]
	if st == nil {
		if len(sc.rxState) >= maxTrackedSRTPSSRCs && len(sc.lastUsedSeq) > 0 {
			evict := sc.lastUsedSeq[0]
			sc.lastUsedSeq = sc.lastUsedSeq[1:]
			delete(sc.rxState, evict)
		}
		st = &srtpRXStream{}
		sc.rxState[ssrc] = st
		sc.lastUsedSeq = append(sc.lastUsedSeq, ssrc)
	} else if !st.checkReplay(candIdx) {
		sc.rxMu.Unlock()
		return nil, errSRTPReplay
	}
	st.commitReplay(candIdx)
	sc.rxMu.Unlock()
	return plain, nil
}

type srtpPair struct {
	tx            *srtpContext
	rx            *srtpContext
	prevRx        *srtpContext
	prevRxUntilNs int64
}

func deriveDTLSKeyPair(conn *dtls.Conn, isClient bool) (*srtpPair, error) {
	profile, hasProfile := conn.SelectedSRTPProtectionProfile()
	if !hasProfile || profile != dtls.SRTP_AEAD_AES_128_GCM {
		return nil, fmt.Errorf("webrtc: unsupported or missing SRTP protection profile (%v, %t)", profile, hasProfile)
	}
	state, ok := conn.ConnectionState()
	if !ok {
		return nil, errors.New("webrtc: DTLS connection state unavailable after handshake")
	}
	// RFC 5764 Section 4.2 + RFC 7714 Section 13:
	// client_write_key(16) || server_write_key(16) || client_write_salt(12) || server_write_salt(12)
	ekm, err := state.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 56)
	if err != nil {
		return nil, fmt.Errorf("webrtc: ExportKeyingMaterial failed: %w", err)
	}
	if len(ekm) != 56 {
		return nil, fmt.Errorf("webrtc: unexpected EKM length %d", len(ekm))
	}
	cliCtx, err := newSRTPContext(ekm[0:16], ekm[32:44])
	if err != nil {
		return nil, err
	}
	srvCtx, err := newSRTPContext(ekm[16:32], ekm[44:56])
	if err != nil {
		return nil, err
	}
	if isClient {
		return &srtpPair{tx: cliCtx, rx: srvCtx}, nil
	}
	return &srtpPair{tx: srvCtx, rx: cliCtx}, nil
}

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
	// Compact static VP8 interframe keepalives (~92%) with occasional (~8%) refresh frames
	if randBoolPct(8) {
		return randRange(380, 680)
	}
	return randRange(145, 360)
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

type mediaSchedule struct {
	persona                callPersona
	lastVideoTxNano        int64
	nextVideoKeepaliveNano int64
	nextRTCPNano           int64
	nextTWCCNano           int64
	lastTWCCSentNano       int64
	rtcpAudioTurn          uint32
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
	nextVK := atomic.LoadInt64(&s.nextVideoKeepaliveNano)
	if nextVK == 0 {
		atomic.CompareAndSwapInt64(&s.nextVideoKeepaliveNano, 0, nowNs+int64(randRange(s.persona.videoKeepaliveMinMs, s.persona.videoKeepaliveMaxMs))*int64(time.Millisecond))
		return false
	}
	if nowNs < nextVK {
		return false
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

func randomICEUsername() string {
	var ufragBytes [8]byte
	_, _ = rand.Read(ufragBytes[:])
	return hex.EncodeToString(ufragBytes[0:4]) + ":" + hex.EncodeToString(ufragBytes[4:8])
}

func randomICEHostPriority() uint32 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	localPref := uint32(65535 - int(b[0]&0x07))
	return (126 << 24) | (localPref << 8) | 255
}

func randomICETiebreaker() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

func buildSTUNBindingRequest(username, stunSecret string) ([]byte, error) {
	return buildSTUNBindingRequestWithICE(username, stunSecret, randomICEHostPriority(), randomICETiebreaker())
}

func buildSTUNBindingRequestWithICE(username, stunSecret string, priority uint32, controlling uint64) ([]byte, error) {
	var priBuf [4]byte
	binary.BigEndian.PutUint32(priBuf[:], priority)
	var ctrlBuf [8]byte
	binary.BigEndian.PutUint64(ctrlBuf[:], controlling)
	setters := []stun.Setter{
		stun.TransactionID,
		stun.BindingRequest,
		stun.NewUsername(username),
		&stun.RawAttribute{Type: stun.AttrPriority, Value: priBuf[:]},
		&stun.RawAttribute{Type: stun.AttrICEControlling, Value: ctrlBuf[:]},
	}
	if stunSecret != "" {
		setters = append(setters, stun.NewShortTermIntegrity(stunSecret))
	}
	setters = append(setters, stun.Fingerprint)
	msg, err := stun.Build(setters...)
	if err != nil {
		return nil, err
	}
	return msg.Raw, nil
}

type clientSession struct {
	iceUser      atomic.Pointer[string]
	mode         uint32 // stores clientProtocolMode atomically
	state        uint32 // stores clientSessionState atomically
	keySwapMu    sync.RWMutex
	srtp         atomic.Pointer[srtpPair]
	media        rtpMediaState
	sched        mediaSchedule
	remoteAddr   atomic.Value // stores remoteAddrBox
	lastSeenNano int64
	lastRTPNano  int64
	lastStunSec   int64
	stunCount     uint32
	markerTimerMu sync.Mutex
	markerTimer   *time.Timer
}

func (sess *clientSession) getICEUser() string {
	p := sess.iceUser.Load()
	if p == nil {
		return ""
	}
	return *p
}

func (sess *clientSession) setICEUser(u string) {
	sess.iceUser.Store(&u)
}

func (sess *clientSession) armMarkerTimer(server *ServerPacketConn, addr net.Addr) {
	sess.markerTimerMu.Lock()
	if sess.markerTimer != nil {
		sess.markerTimer.Stop()
	}
	sess.markerTimer = time.AfterFunc(sess.media.persona.markerDuration(), func() {
		sess.flushVideoMarker(server, addr)
	})
	sess.markerTimerMu.Unlock()
}

func (sess *clientSession) stopMarkerTimer() {
	sess.markerTimerMu.Lock()
	if sess.markerTimer != nil {
		sess.markerTimer.Stop()
		sess.markerTimer = nil
	}
	sess.markerTimerMu.Unlock()
}

func (sess *clientSession) flushVideoMarker(server *ServerPacketConn, addr net.Addr) {
	if sess.media.isFrameClosed() {
		return
	}
	explicitTrue := true
	_ = server.sendWrappedRTP(nil, addr, sess, false, true, &explicitTrue, true, false)
}

type udpLikePacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

var rtpBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpBufferSize)
		return &b
	},
}

// fillJunk fills a buffer with cryptographically secure random bytes to match Opus VBR / VP8 padding entropy.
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

// ============================================================================
// ServerPacketConn (Dual-Protocol Masquerade + STUN + RTP Padding + RTCP)
// ============================================================================

type dtlsSessionEntry struct {
	demux         *dtlsDemuxConn
	clientRandom  [32]byte
	readyDone     chan struct{}
	earlyWaitUsed uint32
}

type ipRateBucket struct {
	lastSec int64
	count   int
}

const (
	maxServerSessions    = 50000
	maxConcurrentDTLS    = 2000
	maxRateLimiterIPs    = 10000
	rateLimiterMaxAgeSec = 10
	dtlsRateLimitPerSec  = 15
	stunRateLimitPerSec  = 25
)

const migrationAliasGrace = 15 * time.Second

type migrationAlias struct {
	sess    *clientSession
	untilNs int64
}

type ServerPacketConn struct {
	Conn net.PacketConn

	sessions     sync.Map // string (remote addr) -> *clientSession
	dtlsDemuxes  sync.Map // string (remote addr) -> *dtlsSessionEntry
	userSessions sync.Map // string (iceUsername) -> *clientSession
	staleAliases sync.Map // string (old remote addr) -> migrationAlias
	readBuf      []byte
	readMutex    sync.Mutex

	sessionCount       int64
	dtlsHandshakeCount int64
	dtlsLimiterMu      sync.Mutex
	dtlsLimiter        map[string]*ipRateBucket
	stunLimiterMu      sync.Mutex
	stunLimiter        map[string]*ipRateBucket
	stunAuthIPMu       sync.Mutex
	stunAuthIPs        map[string]int64

	serverVideoSSRC      uint32
	serverAudioSSRC      uint32
	strict               bool
	stunSecrets          []string
	stunSecretsProvider  func() []string
	cachedSTUNSecrets    atomic.Pointer[cachedSTUNSecretsBox]
	nowFunc              func() time.Time
	disableAutoKeepalive bool
	onKeys               func(addr string, tx, rx *srtpContext) // unexported test hook

	ctx       context.Context
	cancel    context.CancelFunc
	closeCh   chan struct{}
	closeOnce sync.Once
}

type cachedSTUNSecretsBox struct {
	secrets  []string
	cachedAt int64
}

var (
	_ net.PacketConn    = (*ServerPacketConn)(nil)
	_ udpLikePacketConn = (*ServerPacketConnUDP)(nil)
)

type ServerPacketConnUDP struct {
	*ServerPacketConn
	UDPConn udpLikePacketConn
}

func WrapServerPacketConn(conn net.PacketConn) net.PacketConn {
	return WrapServerPacketConnWithOptions(conn, false)
}

func WrapServerPacketConnWithOptions(conn net.PacketConn, strict bool) net.PacketConn {
	return WrapServerPacketConnWithConfig(conn, ServerConfig{Strict: strict})
}

// WrapServerPacketConnWithConfig wraps conn with configured strict active-probe defense
// and optional per-credential STUN secret verification.
func WrapServerPacketConnWithConfig(conn net.PacketConn, cfg ServerConfig) net.PacketConn {
	return wrapServerPacketConnCustom(conn, cfg, nil, false)
}

func wrapServerPacketConnCustom(conn net.PacketConn, cfg ServerConfig, nowFn func() time.Time, disableAutoKeepalive bool) net.PacketConn {
	var ssrcBytes [8]byte
	_, _ = rand.Read(ssrcBytes[:])

	ctx, cancel := context.WithCancel(context.Background())
	secretsCopy := append([]string(nil), cfg.STUNSecrets...)

	spc := &ServerPacketConn{
		Conn:                 conn,
		readBuf:              make([]byte, udpBufferSize),
		serverVideoSSRC:      binary.BigEndian.Uint32(ssrcBytes[0:4]),
		serverAudioSSRC:      binary.BigEndian.Uint32(ssrcBytes[4:8]),
		strict:               cfg.Strict,
		stunSecrets:          secretsCopy,
		stunSecretsProvider:  cfg.STUNSecretsProvider,
		nowFunc:              nowFn,
		disableAutoKeepalive: disableAutoKeepalive,
		ctx:                  ctx,
		cancel:               cancel,
		closeCh:              make(chan struct{}),
		dtlsLimiter:          make(map[string]*ipRateBucket),
		stunLimiter:          make(map[string]*ipRateBucket),
		stunAuthIPs:          make(map[string]int64),
	}

	go spc.mediaAndCleanupWorker()

	if udpConn, ok := conn.(udpLikePacketConn); ok {
		return &ServerPacketConnUDP{
			ServerPacketConn: spc,
			UDPConn:          udpConn,
		}
	}
	return spc
}

func (c *ServerPacketConn) activeSTUNSecrets() []string {
	nowNs := c.now().UnixNano()
	if box := c.cachedSTUNSecrets.Load(); box != nil && nowNs-box.cachedAt < int64(1*time.Second) {
		return box.secrets
	}
	var out []string
	if len(c.stunSecrets) > 0 {
		out = append(out, c.stunSecrets...)
	}
	if c.stunSecretsProvider != nil {
		out = append(out, c.stunSecretsProvider()...)
	}
	c.cachedSTUNSecrets.Store(&cachedSTUNSecretsBox{secrets: out, cachedAt: nowNs})
	return out
}

func (c *ServerPacketConn) hasSTUNAuth() bool {
	for _, s := range c.activeSTUNSecrets() {
		if s != "" {
			return true
		}
	}
	return false
}

func (c *ServerPacketConn) allowIPRate(mu *sync.Mutex, limiter map[string]*ipRateBucket, limitPerSec int, addr net.Addr) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	nowSec := c.now().Unix()

	mu.Lock()
	defer mu.Unlock()

	if b, ok := limiter[host]; ok {
		if b.lastSec != nowSec {
			b.lastSec = nowSec
			b.count = 1
			return true
		}
		if b.count >= limitPerSec {
			return false
		}
		b.count++
		return true
	}

	if len(limiter) >= maxRateLimiterIPs {
		for k, v := range limiter {
			if nowSec-v.lastSec > rateLimiterMaxAgeSec {
				delete(limiter, k)
			}
		}
		// Enforce a hard upper bound even during a sub-10s multi-IP flood.
		if len(limiter) >= maxRateLimiterIPs {
			var oldestKey string
			var oldestSec int64
			first := true
			for k, v := range limiter {
				if first || v.lastSec < oldestSec {
					oldestKey = k
					oldestSec = v.lastSec
					first = false
				}
			}
			if !first {
				delete(limiter, oldestKey)
			}
		}
	}

	limiter[host] = &ipRateBucket{lastSec: nowSec, count: 1}
	return true
}

const stunIPGraceWindow = 5 * time.Second

func hostFromAddr(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (c *ServerPacketConn) recordSTUNAuthIP(addr net.Addr) {
	if addr == nil {
		return
	}
	host := hostFromAddr(addr)
	nowNs := c.now().UnixNano()
	windowNs := int64(stunIPGraceWindow)

	c.stunAuthIPMu.Lock()
	defer c.stunAuthIPMu.Unlock()
	if c.stunAuthIPs == nil {
		c.stunAuthIPs = make(map[string]int64)
	}
	if len(c.stunAuthIPs) >= maxRateLimiterIPs {
		for k, ts := range c.stunAuthIPs {
			if nowNs-ts > windowNs {
				delete(c.stunAuthIPs, k)
			}
		}
		if len(c.stunAuthIPs) >= maxRateLimiterIPs {
			var oldestKey string
			var oldestTs int64
			first := true
			for k, ts := range c.stunAuthIPs {
				if first || ts < oldestTs {
					oldestKey = k
					oldestTs = ts
					first = false
				}
			}
			if !first {
				delete(c.stunAuthIPs, oldestKey)
			}
		}
	}
	c.stunAuthIPs[host] = nowNs
}

func (c *ServerPacketConn) hasRecentSTUNAuthIP(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	host := hostFromAddr(addr)
	nowNs := c.now().UnixNano()

	c.stunAuthIPMu.Lock()
	defer c.stunAuthIPMu.Unlock()
	if c.stunAuthIPs == nil {
		return false
	}
	ts, ok := c.stunAuthIPs[host]
	if !ok {
		return false
	}
	if nowNs < ts || nowNs-ts > int64(stunIPGraceWindow) {
		delete(c.stunAuthIPs, host)
		return false
	}
	return true
}

func (c *ServerPacketConn) allowDTLS(addr net.Addr) bool {
	if atomic.LoadInt64(&c.dtlsHandshakeCount) >= maxConcurrentDTLS {
		return false
	}
	return c.allowIPRate(&c.dtlsLimiterMu, c.dtlsLimiter, dtlsRateLimitPerSec, addr)
}

func (c *ServerPacketConn) allowSTUN(addr net.Addr) bool {
	return c.allowIPRate(&c.stunLimiterMu, c.stunLimiter, stunRateLimitPerSec, addr)
}

func (c *ServerPacketConn) now() time.Time {
	return nowOrDefault(c.nowFunc)
}

func writeControlPair(conn net.PacketConn, addr net.Addr, twccPkt, srPkt []byte) error {
	if len(twccPkt) > 0 {
		if _, err := conn.WriteTo(twccPkt, addr); err != nil {
			return err
		}
	}
	if len(srPkt) > 0 {
		if _, err := conn.WriteTo(srPkt, addr); err != nil {
			return err
		}
	}
	return nil
}

func wrapAndSendRTP(conn net.PacketConn, addr net.Addr, p []byte, media *rtpMediaState, sched *mediaSchedule, now time.Time, forceAudio, sameTS bool, explicitMarker *bool, videoKeepalive bool, tx *srtpContext) (bool, bool, error) {
	if tx == nil {
		return false, false, errSRTPNotReady
	}
	if !forceAudio && !videoKeepalive && explicitMarker == nil && len(p) > maxRTPFragPayload {
		if chunks := splitRTPPayload(p, maxRTPFragPayload); len(chunks) >= 2 {
			fragID := uint8(atomic.AddUint32(&media.fragSeq, 1))
			total := uint8(len(chunks))
			var lastErr error
			lastMarker := false
			for i, chunk := range chunks {
				sliceSameTS := i > 0
				fragMeta := [2]byte{fragID, (uint8(i) << 4) | total}
				bufPtr := rtpBufferPool.Get().(*[]byte)
				buf := *bufPtr
				wrappedLen := wrapMediaPacketWithMeta(buf, chunk, media, now, false, sliceSameTS, nil, false, &fragMeta, tx)
				if wrappedLen <= 0 {
					rtpBufferPool.Put(bufPtr)
					return false, false, errSRTPNotReady
				}
				lastMarker = wrappedLen > 1 && (buf[1]&0x80) != 0
				_, err := conn.WriteTo(buf[:wrappedLen], addr)
				rtpBufferPool.Put(bufPtr)
				if err != nil {
					lastErr = err
				}
			}
			if lastErr == nil && sched != nil {
				atomic.StoreInt64(&sched.lastVideoTxNano, now.UnixNano())
			}
			return true, lastMarker, lastErr
		}
	}
	bufPtr := rtpBufferPool.Get().(*[]byte)
	buf := *bufPtr
	wrappedLen := wrapMediaPacketWithCipher(buf, p, media, now, forceAudio, sameTS, explicitMarker, videoKeepalive, tx)
	if wrappedLen <= 0 {
		rtpBufferPool.Put(bufPtr)
		return false, false, errSRTPNotReady
	}
	isVideo := wrappedLen > 2 && (buf[1]&0x7F) == PayloadTypeVP8Video
	isMarker := wrappedLen > 1 && (buf[1]&0x80) != 0
	_, err := conn.WriteTo(buf[:wrappedLen], addr)
	rtpBufferPool.Put(bufPtr)
	if err == nil && isVideo && sched != nil {
		atomic.StoreInt64(&sched.lastVideoTxNano, now.UnixNano())
	}
	return isVideo, isMarker, err
}

func (c *ServerPacketConn) mediaAndCleanupWorker() {
	cleanupTicker := time.NewTicker(10 * time.Second)
	audioTicker := time.NewTicker(20 * time.Millisecond)
	defer cleanupTicker.Stop()
	defer audioTicker.Stop()

	for {
		select {
		case <-c.closeCh:
			return
		case <-cleanupTicker.C:
			nowNano := c.now().UnixNano()
			c.sessions.Range(func(key, value interface{}) bool {
				if sess, ok := value.(*clientSession); ok {
					lastSeen := atomic.LoadInt64(&sess.lastSeenNano)
					maxAge := int64(3 * time.Minute)
					if atomic.LoadUint32(&sess.state) == uint32(stateUnknown) {
						maxAge = int64(15 * time.Second)
					}
					if nowNano-lastSeen > maxAge {
						if c.sessions.CompareAndDelete(key, sess) {
							sess.stopMarkerTimer()
							atomic.AddInt64(&c.sessionCount, -1)
							if entryVal, ok := c.dtlsDemuxes.LoadAndDelete(key); ok {
								if entry, ok := entryVal.(*dtlsSessionEntry); ok && entry.demux != nil {
									_ = entry.demux.Close()
								}
							}
							if user := sess.getICEUser(); user != "" {
								c.userSessions.CompareAndDelete(user, sess)
							}
						}
					}
				}
				return true
			})
			c.staleAliases.Range(func(key, value interface{}) bool {
				if alias, ok := value.(migrationAlias); ok && nowNano > alias.untilNs {
					c.staleAliases.Delete(key)
				}
				return true
			})
		case <-audioTicker.C:
			if c.disableAutoKeepalive {
				continue
			}
			now := c.now()
			nowNano := now.UnixNano()
			closedErr := false
			c.sessions.Range(func(_, value interface{}) bool {
				sess, ok := value.(*clientSession)
				if !ok || atomic.LoadUint32(&sess.mode) != uint32(modeWebRTCRTP) {
					return true
				}
				pair := sess.srtp.Load()
				if pair == nil || pair.tx == nil {
					return true
				}
				lastRTP := atomic.LoadInt64(&sess.lastRTPNano)
				lastSeen := atomic.LoadInt64(&sess.lastSeenNano)
				if lastRTP == 0 || (nowNano-lastRTP > int64(2500*time.Millisecond) && nowNano-lastSeen > int64(20*time.Second)) {
					return true
				}
				boxVal := sess.remoteAddr.Load()
				box, ok := boxVal.(remoteAddrBox)
				if !ok || box.addr == nil {
					return true
				}
				isActive := nowNano-lastRTP <= int64(2500*time.Millisecond)
				if sess.sched.shouldSendAudioKeepalive(&sess.media, nowNano, isActive) {
					if err := c.sendWrappedRTP(nil, box.addr, sess, true, false, nil, false, false); errors.Is(err, net.ErrClosed) {
						closedErr = true
						return false
					}
				}
				if sess.sched.shouldSendVideoKeepalive(nowNano, isActive) {
					if err := c.sendWrappedRTP(nil, box.addr, sess, false, false, nil, true, false); errors.Is(err, net.ErrClosed) {
						closedErr = true
						return false
					}
				}
				sess.keySwapMu.RLock()
				curPair := sess.srtp.Load()
				var twccPkt, srPkt []byte
				if curPair != nil && curPair.tx != nil {
					twccPkt, srPkt = sess.sched.popScheduledControl(&sess.media, now, isActive, curPair.tx)
				}
				sess.keySwapMu.RUnlock()
				if err := writeControlPair(c.Conn, box.addr, twccPkt, srPkt); errors.Is(err, net.ErrClosed) {
					closedErr = true
					return false
				}
				return true
			})
			if closedErr {
				return
			}
		}
	}
}

// SendRTCPCompound emits an RFC 7714 Compound SRTCP packet (Video SR + SDES + optional TWCC) for a tracked peer.
func (c *ServerPacketConn) SendRTCPCompound(addr net.Addr, includeFeedback bool) error {
	if addr == nil {
		return nil
	}
	sess := c.getOrCreateSession(addr.String())
	if sess == nil {
		return errSRTPNotReady
	}
	sess.keySwapMu.RLock()
	pair := sess.srtp.Load()
	if pair == nil || pair.tx == nil {
		sess.keySwapMu.RUnlock()
		return errSRTPNotReady
	}
	pkt := buildSRTCPCompoundReport(&sess.media, c.now(), false, includeFeedback, pair.tx)
	sess.keySwapMu.RUnlock()
	_, err := c.Conn.WriteTo(pkt, addr)
	return err
}

// SendAudioRTCPCompound emits an RFC 7714 Compound SRTCP packet for the audio SSRC (Audio SR + SDES).
func (c *ServerPacketConn) SendAudioRTCPCompound(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	sess := c.getOrCreateSession(addr.String())
	if sess == nil {
		return errSRTPNotReady
	}
	sess.keySwapMu.RLock()
	pair := sess.srtp.Load()
	if pair == nil || pair.tx == nil {
		sess.keySwapMu.RUnlock()
		return errSRTPNotReady
	}
	pkt := buildSRTCPCompoundReport(&sess.media, c.now(), true, false, pair.tx)
	sess.keySwapMu.RUnlock()
	_, err := c.Conn.WriteTo(pkt, addr)
	return err
}

// SendTWCCFeedback emits a standalone RFC 5506 Reduced-Size SRTCP RTPFB Transport-CC packet (PT=205, FMT=15).
func (c *ServerPacketConn) SendTWCCFeedback(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	sess := c.getOrCreateSession(addr.String())
	if sess == nil {
		return errSRTPNotReady
	}
	sess.keySwapMu.RLock()
	pair := sess.srtp.Load()
	var pkt []byte
	if pair != nil && pair.tx != nil {
		pkt = buildSRTCPTransportCCFeedback(&sess.media, pair.tx)
	}
	sess.keySwapMu.RUnlock()
	if pair == nil || pair.tx == nil {
		return errSRTPNotReady
	}
	if len(pkt) > 0 {
		_, err := c.Conn.WriteTo(pkt, addr)
		return err
	}
	return nil
}

func (c *ServerPacketConn) getOrCreateSession(addrStr string) *clientSession {
	val, loaded := c.sessions.Load(addrStr)
	nowNano := c.now().UnixNano()
	if loaded {
		sess := val.(*clientSession)
		atomic.StoreInt64(&sess.lastSeenNano, nowNano)
		return sess
	}

	for {
		cur := atomic.LoadInt64(&c.sessionCount)
		if cur >= maxServerSessions {
			return nil
		}
		if atomic.CompareAndSwapInt64(&c.sessionCount, cur, cur+1) {
			break
		}
	}

	var seed []byte
	if len(c.stunSecrets) > 0 {
		seed = []byte(c.stunSecrets[0] + ":" + addrStr)
	} else if c.stunSecretsProvider != nil {
		if sec := c.stunSecretsProvider(); len(sec) > 0 {
			seed = []byte(sec[0] + ":" + addrStr)
		}
	}
	persona := deriveCallPersona(seed)

	sess := &clientSession{
		mode:         uint32(modeUnknown),
		lastSeenNano: nowNano,
	}
	sess.media.persona = persona
	sess.sched.persona = persona
	sess.sched.init(nowNano)
	sess.media.rotate()
	actual, loaded := c.sessions.LoadOrStore(addrStr, sess)
	if loaded {
		atomic.AddInt64(&c.sessionCount, -1)
	}
	return actual.(*clientSession)
}

// randomHandshakeRandom fills all 32 bytes of DTLS ClientRandom/ServerRandom with CSPRNG bytes
// (matching BoringSSL/Chromium instead of embedding a 32-bit gmt_unix_time timestamp).
func randomHandshakeRandom() handshake.Random {
	var b [handshake.RandomLength]byte
	_, _ = rand.Read(b[:])
	var r handshake.Random
	r.GMTUnixTime = time.Unix(int64(binary.BigEndian.Uint32(b[:4])), 0)
	copy(r.RandomBytes[:], b[4:])
	return r
}

func extractDTLSClientHelloRandom(raw []byte) ([32]byte, bool) {
	var out [32]byte
	if len(raw) < dtlsRecordHeaderLen+dtlsHandshakeHeaderLen+34 {
		return out, false
	}
	epoch := binary.BigEndian.Uint16(raw[3:5])
	if raw[0] != dtlsContentTypeHandshake || epoch != 0 || raw[dtlsRecordHeaderLen] != dtlsHandshakeClientHello {
		return out, false
	}
	copy(out[:], raw[dtlsRecordHeaderLen+dtlsHandshakeHeaderLen+2:dtlsRecordHeaderLen+dtlsHandshakeHeaderLen+34])
	return out, true
}

func (c *ServerPacketConn) feedDTLSPacket(raw []byte, addr net.Addr) {
	addrKey := addr.String()
	// Fail-closed in strict mode with configured STUN credentials:
	// drop unauthenticated DTLS handshakes before generating certs or server flights.
	// Allow a short same-IP grace window after an authenticated STUN packet to tolerate
	// symmetric CGNAT source-port rotation between STUN and DTLS ClientHello.
	if c.strict && c.hasSTUNAuth() {
		val, loaded := c.sessions.Load(addrKey)
		if !loaded || atomic.LoadUint32(&val.(*clientSession).state) == uint32(stateUnknown) {
			if !c.hasRecentSTUNAuthIP(addr) {
				return
			}
		}
	}

	helloRand, isClientHello := extractDTLSClientHelloRandom(raw)
	val, loaded := c.dtlsDemuxes.Load(addrKey)
	var demux *dtlsDemuxConn
	if loaded {
		existing := val.(*dtlsSessionEntry)
		if isClientHello && existing.clientRandom != helloRand {
			existing.demux.Close()
			loaded = false
		} else {
			demux = existing.demux
		}
	}
	if !loaded {
		if !c.allowDTLS(addr) {
			return
		}
		demux = newDTLSDemuxConn(c.Conn, addr)
		entry := &dtlsSessionEntry{
			demux:        demux,
			clientRandom: helloRand,
			readyDone:    make(chan struct{}),
		}
		c.dtlsDemuxes.Store(addrKey, entry)
		atomic.AddInt64(&c.dtlsHandshakeCount, 1)

		go func(ent *dtlsSessionEntry, rAddr net.Addr, key string) {
			defer atomic.AddInt64(&c.dtlsHandshakeCount, -1)
			var readyOnce sync.Once
			closeReady := func() {
				readyOnce.Do(func() {
					close(ent.readyDone)
				})
			}
			defer closeReady()
			defer ent.demux.Close()
			defer c.dtlsDemuxes.CompareAndDelete(key, ent)

			cert := getServerPionTLSCertificate()
			conn, err := dtls.ServerWithOptions(ent.demux, rAddr,
				dtls.WithCertificates(cert),
				dtls.WithClientAuth(dtls.RequireAnyClientCert),
				dtls.WithCipherSuites(
					dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
					dtls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				),
				dtls.WithExtendedMasterSecret(dtls.RequestExtendedMasterSecret),
				dtls.WithSRTPProtectionProfiles(
					dtls.SRTP_AEAD_AES_128_GCM,
				),
				dtls.WithFlightInterval(300*time.Millisecond),
				dtls.WithMTU(1100),
				dtls.WithServerHelloMessageHook(func(hello handshake.MessageServerHello) handshake.Message {
					hello.Random = randomHandshakeRandom()
					return &hello
				}),
			)
			if err != nil {
				return
			}
			defer conn.Close()

			hsCtx, hsCancel := context.WithTimeout(c.ctx, 15*time.Second)
			err = conn.HandshakeContext(hsCtx)
			hsCancel()
			if err != nil {
				return
			}

			pair, err := deriveDTLSKeyPair(conn, false)
			if err != nil {
				return
			}

			sess := c.getOrCreateSession(key)
			if sess == nil {
				return
			}
			sess.keySwapMu.Lock()
			nowNs := c.now().UnixNano()
			oldPair := sess.srtp.Load()
			var prevRx *srtpContext
			var prevUntilNs int64
			if oldPair != nil && oldPair.rx != nil {
				prevRx = oldPair.rx
				prevUntilNs = nowNs + int64(15*time.Second)
			}
			sess.media.resetROCsForNewKeys()
			sess.srtp.Store(&srtpPair{
				tx:            pair.tx,
				rx:            pair.rx,
				prevRx:        prevRx,
				prevRxUntilNs: prevUntilNs,
			})
			atomic.StoreUint32(&sess.state, uint32(stateSignaled))
			atomic.StoreUint32(&sess.mode, uint32(modeWebRTCRTP))
			atomic.StoreInt64(&sess.lastSeenNano, nowNs)
			sess.remoteAddr.Store(remoteAddrBox{addr: rAddr})
			if iceUser := sess.getICEUser(); iceUser != "" {
				c.userSessions.Store(iceUser, sess)
			}
			sess.keySwapMu.Unlock()
			closeReady()
			if c.onKeys != nil {
				c.onKeys(key, pair.tx, pair.rx)
			}

			buf := make([]byte, 1500)
			for {
				_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, rErr := conn.Read(buf)
				if rErr != nil || n == 0 {
					break
				}
			}
		}(entry, addr, addrKey)
	}

	pktCopy := make([]byte, len(raw))
	copy(pktCopy, raw)
	select {
	case demux.inCh <- pktCopy:
	default:
	}
}

func (c *ServerPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		c.readMutex.Lock()
		n, addr, err = c.Conn.ReadFrom(c.readBuf)
		if n <= 0 || err != nil {
			c.readMutex.Unlock()
			return n, addr, err
		}

		raw := c.readBuf[:n]
		addrStr := addr.String()

		// 1. Check for Active STUN Probes (RFC 5389 / 8489 / 7675 Consent Freshness)
		if n >= 20 && stun.IsMessage(raw) {
			if resp, ok := c.handleSTUNBindingRequest(raw, addr); ok {
				_, _ = c.Conn.WriteTo(resp, addr)
				c.readMutex.Unlock()
				continue
			}
		}

		// 2. DTLS 1.2 Handshake (RFC 7983: 20..63)
		if isDTLSPacket(raw) {
			c.feedDTLSPacket(raw, addr)
			c.readMutex.Unlock()
			continue
		}

		// 3. RFC 7983 Demultiplexer: WebRTC vs Standard Hysteria QUIC
		firstByte := raw[0]

		// 2A. Aetheria True WebRTC Packet (RTP/RTCP V=2, 0x80..0xBF)
		if firstByte >= 0x80 && firstByte <= 0xBF && n >= rtpHeaderLen {
			var sess *clientSession
			val, loaded := c.sessions.Load(addrStr)
			if !loaded {
				if c.strict && c.hasSTUNAuth() {
					c.readMutex.Unlock()
					continue
				}
				sess = c.getOrCreateSession(addrStr)
				if sess == nil {
					c.readMutex.Unlock()
					continue
				}
			} else {
				sess = val.(*clientSession)
			}

			// In strict mode with STUN secrets, enforce WebRTC state machine (peer must have performed authenticated STUN or completed DTLS)
			if c.strict && c.hasSTUNAuth() && atomic.LoadUint32(&sess.state) == uint32(stateUnknown) {
				c.readMutex.Unlock()
				continue
			}

			pair := sess.srtp.Load()
			if pair == nil || pair.rx == nil {
				// If the client finished DTLS Flight 6 a fraction of a millisecond before
				// our DTLS goroutine stored derived EKM keys, wait briefly once for readyDone.
				// Crucially: unlock c.readMutex so we never cause Head-of-Line blocking or DoS
				// for other incoming connections while waiting for keys to derive.
				if val, loaded := c.dtlsDemuxes.Load(addrStr); loaded {
					ent := val.(*dtlsSessionEntry)
					if atomic.CompareAndSwapUint32(&ent.earlyWaitUsed, 0, 1) {
						pktCopy := make([]byte, len(raw))
						copy(pktCopy, raw)
						c.readMutex.Unlock()

						tWait := time.NewTimer(25 * time.Millisecond)
						select {
						case <-ent.readyDone:
							tWait.Stop()
						case <-tWait.C:
						case <-c.ctx.Done():
							tWait.Stop()
						}

						c.readMutex.Lock()
						raw = pktCopy
						pair = sess.srtp.Load()
					}
				}
			}
			if pair == nil || pair.rx == nil {
				c.readMutex.Unlock()
				continue
			}

			// Check if this is an RTCP telemetry/keepalive packet (PT 200..206)
			pt := raw[1] & 0x7F
			if pt >= 72 && pt <= 78 || (raw[1] >= 200 && raw[1] <= 206) {
				now := c.now()
				if _, ok := handleIncomingSRTCP(&sess.media, raw, now, pair.rx, pair.prevRx, pair.prevRxUntilNs); ok {
					atomic.StoreUint32(&sess.mode, uint32(modeWebRTCRTP))
					atomic.StoreInt64(&sess.lastSeenNano, now.UnixNano())
					sess.remoteAddr.Store(remoteAddrBox{addr: addr})
				}
				c.readMutex.Unlock()
				continue
			}

			// Valid RTP Data Packet: verify AEAD tag + ROC, strip extensions, padding, and Opus/VP8 framing
			now := c.now()
			nowNs := now.UnixNano()
			payloadLen, peerSSRC, peerSeq, ok := unwrapRTPPacketWithFrag(p, raw, pair.rx, pair.prevRx, &sess.media.fragReasm, nowNs, pair.prevRxUntilNs)
			if !ok {
				c.readMutex.Unlock()
				continue
			}

			atomic.StoreUint32(&sess.mode, uint32(modeWebRTCRTP))
			atomic.StoreInt64(&sess.lastSeenNano, nowNs)
			if payloadLen > 0 {
				atomic.StoreInt64(&sess.lastRTPNano, nowNs)
			}
			sess.remoteAddr.Store(remoteAddrBox{addr: addr})
			peerTS := binary.BigEndian.Uint32(raw[4:8])
			queued := sess.media.recordPeerRTP(peerSSRC, peerSeq, peerTS, pt == PayloadTypeVP8Video || pt == 96, raw, now)
			var dynTWCC []byte
			if !c.disableAutoKeepalive && queued >= 16 {
				sess.keySwapMu.RLock()
				if txPair := sess.srtp.Load(); txPair != nil && txPair.tx != nil {
					dynTWCC = sess.sched.maybeDynamicTWCC(&sess.media, queued, nowNs, txPair.tx)
				}
				sess.keySwapMu.RUnlock()
			}

			c.readMutex.Unlock()
			if len(dynTWCC) > 0 {
				_, _ = c.Conn.WriteTo(dynTWCC, addr)
			}
			if payloadLen > 0 {
				return payloadLen, addr, nil
			}

			// Pure padding / Opus CN / VP8 temporal keepalive packet, silently absorbed
			continue
		}

		// 2B. Standard Hysteria 2 / QUIC packet (Karing / Sing-box / Nekobox)
		// QUIC Long Header is 0xC0..0xFF (192..255)
		// QUIC Short Header is 0x40..0x7F (64..127)
		if firstByte >= 0xC0 || (firstByte >= 0x40 && firstByte <= 0x7F) {
			if c.strict {
				// Strict Mode: silently drop unmasked QUIC packets.
				// This completely protects the server against active DPI probing (e.g. TSPPU / GFW QUIC Initial probes),
				// ensuring the port only ever responds to authenticated WebRTC RTP or legitimate STUN probes.
				c.readMutex.Unlock()
				continue
			}
			if sess := c.getOrCreateSession(addrStr); sess != nil {
				atomic.StoreUint32(&sess.mode, uint32(modeStandardQUIC))
			}
			copy(p, raw)
			c.readMutex.Unlock()
			return n, addr, nil
		}

		// Unknown fallback
		if c.strict {
			// In strict mode, drop any unrecognized non-WebRTC payload
			c.readMutex.Unlock()
			continue
		}
		copy(p, raw)
		c.readMutex.Unlock()
		return n, addr, nil
	}
}

func (c *ServerPacketConn) sendWrappedRTP(p []byte, addr net.Addr, sess *clientSession, forceAudio bool, sameTS bool, explicitMarker *bool, videoKeepalive bool, updateActivity bool) error {
	sess.keySwapMu.RLock()
	pair := sess.srtp.Load()
	if pair == nil || pair.tx == nil {
		sess.keySwapMu.RUnlock()
		return errSRTPNotReady
	}
	now := c.now()
	isVideo, isMarker, err := wrapAndSendRTP(c.Conn, addr, p, &sess.media, &sess.sched, now, forceAudio, sameTS, explicitMarker, videoKeepalive, pair.tx)
	sess.keySwapMu.RUnlock()
	if err == nil {
		if isVideo {
			if isMarker {
				sess.stopMarkerTimer()
			} else {
				sess.armMarkerTimer(c, addr)
			}
		}
		if updateActivity {
			nowNs := now.UnixNano()
			atomic.StoreInt64(&sess.lastSeenNano, nowNs)
			atomic.StoreInt64(&sess.lastRTPNano, nowNs)
			sess.remoteAddr.Store(remoteAddrBox{addr: addr})
		}
	}
	return err
}

func (c *ServerPacketConn) lookupSessionForWrite(addrStr string, nowNs int64) (*clientSession, net.Addr) {
	if val, ok := c.sessions.Load(addrStr); ok {
		return val.(*clientSession), nil
	}
	if val, ok := c.staleAliases.Load(addrStr); ok {
		alias := val.(migrationAlias)
		if nowNs <= alias.untilNs && alias.sess != nil {
			if box, ok := alias.sess.remoteAddr.Load().(remoteAddrBox); ok && box.addr != nil {
				return alias.sess, box.addr
			}
			return alias.sess, nil
		}
		c.staleAliases.Delete(addrStr)
	}
	return nil, nil
}

func (c *ServerPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	addrStr := addr.String()
	sess, redirectAddr := c.lookupSessionForWrite(addrStr, c.now().UnixNano())
	if sess == nil {
		if c.strict {
			// Avoid leaking orphan sessions or returning fatal WriteTo errors to quic-go
			// for stale/pre-migration addresses.
			return len(p), nil
		}
		return c.Conn.WriteTo(p, addr)
	}
	targetAddr := addr
	if redirectAddr != nil {
		targetAddr = redirectAddr
	}

	// If this client communicates via True WebRTC, wrap outgoing QUIC packet into padded RTP
	if atomic.LoadUint32(&sess.mode) == uint32(modeWebRTCRTP) {
		if err = c.sendWrappedRTP(p, targetAddr, sess, len(p) == 0, false, nil, false, true); err == nil {
			return len(p), nil
		}
		return 0, err
	}
	if c.strict {
		return len(p), nil
	}

	// Standard Hysteria 2 client: raw QUIC (only in non-strict dual-protocol mode)
	return c.Conn.WriteTo(p, addr)
}

// WriteToVideoSlice sends an explicit VP8 video slice packet for frame-accurate pacing tests or slicers.
func (c *ServerPacketConn) WriteToVideoSlice(p []byte, addr net.Addr, marker bool, sameTS bool) (n int, err error) {
	addrStr := addr.String()
	sess, redirectAddr := c.lookupSessionForWrite(addrStr, c.now().UnixNano())
	if sess == nil {
		if c.strict {
			return len(p), nil
		}
		return c.Conn.WriteTo(p, addr)
	}
	targetAddr := addr
	if redirectAddr != nil {
		targetAddr = redirectAddr
	}
	if atomic.LoadUint32(&sess.mode) == uint32(modeWebRTCRTP) {
		if err = c.sendWrappedRTP(p, targetAddr, sess, false, sameTS, &marker, false, true); err == nil {
			return len(p), nil
		}
		return 0, err
	}
	if c.strict {
		return len(p), nil
	}
	return c.Conn.WriteTo(p, addr)
}

// SendOpusKeepalive emits a padded, zero-payload encrypted Opus frame to maintain continuous 20ms pacing.
func (c *ServerPacketConn) SendOpusKeepalive(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	sess, redirectAddr := c.lookupSessionForWrite(addr.String(), c.now().UnixNano())
	if sess == nil || atomic.LoadUint32(&sess.mode) != uint32(modeWebRTCRTP) {
		return nil
	}
	if redirectAddr != nil {
		addr = redirectAddr
	}
	return c.sendWrappedRTP(nil, addr, sess, true, false, nil, false, false)
}

// SendVideoKeepalive emits a compact static encrypted VP8 temporal interframe during idle gaps.
func (c *ServerPacketConn) SendVideoKeepalive(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	sess, redirectAddr := c.lookupSessionForWrite(addr.String(), c.now().UnixNano())
	if sess == nil || atomic.LoadUint32(&sess.mode) != uint32(modeWebRTCRTP) {
		return nil
	}
	if redirectAddr != nil {
		addr = redirectAddr
	}
	return c.sendWrappedRTP(nil, addr, sess, false, false, nil, true, false)
}

func (c *ServerPacketConn) verifySTUNIntegrity(msg *stun.Message) (stun.MessageIntegrity, bool) {
	for _, secret := range c.activeSTUNSecrets() {
		if secret == "" {
			continue
		}
		integrity := stun.NewShortTermIntegrity(secret)
		if integrity.Check(msg) == nil {
			return integrity, true
		}
	}
	return nil, false
}

func (c *ServerPacketConn) bindSessionICEUser(sess *clientSession, username string) {
	if sess == nil || username == "" {
		return
	}
	prevUser := sess.getICEUser()
	if prevUser != username {
		sess.setICEUser(username)
		c.userSessions.Store(username, sess)
		if prevUser != "" {
			c.userSessions.CompareAndDelete(prevUser, sess)
		}
		return
	}
	c.userSessions.Store(username, sess)
}

func (c *ServerPacketConn) handleSTUNBindingRequest(raw []byte, addr net.Addr) ([]byte, bool) {
	msg := new(stun.Message)
	msg.Raw = raw
	if err := msg.Decode(); err != nil {
		return nil, false
	}

	if msg.Type == stun.BindingRequest {
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			return nil, false
		}

		matchedIntegrity, isAuth := c.verifySTUNIntegrity(msg)

		// Reject unauthenticated probes early in Strict Mode without allocating session state (anti-DoS / memory exhaustion)
		if c.strict && c.hasSTUNAuth() && !isAuth {
			return nil, false
		}

		// STUN Reflection & Amplification Protection:
		// Rate-limit STUN responses per remote IP before creating session state.
		if !c.allowSTUN(addr) {
			return nil, false
		}

		var username string
		if msg.Contains(stun.AttrUsername) {
			var u stun.Username
			if err := u.GetFrom(msg); err == nil {
				username = string(u)
			}
		}

		addrKey := addr.String()
		var sess *clientSession

		if isAuth && username != "" {
			// Seamless WebRTC Connection Migration / Port Hopping:
			// Check userSessions before allocating a new session so port hops never duplicate
			// entries in c.sessions or inflate sessionCount / keepalive fan-out.
			if val, ok := c.userSessions.Load(username); ok {
				existing := val.(*clientSession)
				if existing.srtp.Load() != nil {
					var oldAddrKey string
					if box, ok := existing.remoteAddr.Load().(remoteAddrBox); ok && box.addr != nil {
						oldAddrKey = box.addr.String()
					}
					existing.remoteAddr.Store(remoteAddrBox{addr: addr})
					atomic.StoreInt64(&existing.lastSeenNano, c.now().UnixNano())
					atomic.StoreUint32(&existing.state, uint32(stateSignaled))

					if oldAddrKey != addrKey {
						nowNs := c.now().UnixNano()
						c.staleAliases.Delete(addrKey)
						if prev, loaded := c.sessions.Swap(addrKey, existing); !loaded {
							atomic.AddInt64(&c.sessionCount, 1)
						} else if prevSess, ok := prev.(*clientSession); ok && prevSess != existing {
							prevSess.stopMarkerTimer()
							if prevUser := prevSess.getICEUser(); prevUser != "" {
								c.userSessions.CompareAndDelete(prevUser, prevSess)
							}
						}
						if oldAddrKey != "" && c.sessions.CompareAndDelete(oldAddrKey, existing) {
							atomic.AddInt64(&c.sessionCount, -1)
							c.staleAliases.Store(oldAddrKey, migrationAlias{
								sess:    existing,
								untilNs: nowNs + int64(migrationAliasGrace),
							})
						}
					} else {
						c.staleAliases.Delete(addrKey)
						c.sessions.Store(addrKey, existing)
					}
					c.bindSessionICEUser(existing, username)
					sess = existing
				}
			}
		}

		if sess == nil {
			sess = c.getOrCreateSession(addrKey)
			if sess == nil {
				return nil, false
			}
			if isAuth {
				// Promote stateSignaled strictly AFTER STUN MESSAGE-INTEGRITY passes.
				c.recordSTUNAuthIP(addr)
				atomic.StoreUint32(&sess.state, uint32(stateSignaled))
				if username != "" {
					c.bindSessionICEUser(sess, username)
				}
			} else if !c.hasSTUNAuth() {
				// When no static STUN secrets are configured (e.g. external HTTP/command auth),
				// accept valid STUN binding and promote session state.
				atomic.StoreUint32(&sess.state, uint32(stateSignaled))
				if username != "" {
					c.bindSessionICEUser(sess, username)
				}
			}
		}

		if isAuth || !c.strict || !c.hasSTUNAuth() {
			// Authenticated client or non-strict compatibility mode
			var setters []stun.Setter
			setters = append(setters,
				stun.NewTransactionIDSetter(msg.TransactionID),
				stun.BindingSuccess,
				&stun.XORMappedAddress{
					IP:   udpAddr.IP,
					Port: udpAddr.Port,
				},
			)
			if isAuth {
				setters = append(setters, matchedIntegrity, stun.Fingerprint)
			} else {
				setters = append(setters, stun.Fingerprint)
			}
			res, err := stun.Build(setters...)
			if err == nil {
				return res.Raw, true
			}
		} else {
			// Strict Mode active probe / scanner rejection:
			// Blackhole silence. Answering 401 Unauthorized creates an observable fingerprint oracle for DPI probers.
			return nil, false
		}
	}
	return nil, false
}

func (c *ServerPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		if c.closeCh != nil {
			close(c.closeCh)
		}
	})
	return c.Conn.Close()
}
func (c *ServerPacketConn) LocalAddr() net.Addr                { return c.Conn.LocalAddr() }
func (c *ServerPacketConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(t) }
func (c *ServerPacketConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c *ServerPacketConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

func (c *ServerPacketConnUDP) SetReadBuffer(bytes int) error         { return c.UDPConn.SetReadBuffer(bytes) }
func (c *ServerPacketConnUDP) SetWriteBuffer(bytes int) error        { return c.UDPConn.SetWriteBuffer(bytes) }
func (c *ServerPacketConnUDP) SyscallConn() (syscall.RawConn, error) { return c.UDPConn.SyscallConn() }

// ============================================================================
// ClientPacketConn (True WebRTC Framing + Padding + Rotation + Keepalive)
// ============================================================================

type hopStateProvider interface {
	HopState() (uint64, <-chan struct{})
}

type dtlsAttempt struct {
	epoch  uint64
	remote string
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

type ClientPacketConn struct {
	Conn        net.PacketConn
	hopProvider hopStateProvider

	media           rtpMediaState
	serverVideoSSRC uint32
	stunSecret      string

	readBuf   []byte
	readMutex sync.Mutex

	remoteAddrMu sync.RWMutex
	remoteAddr   net.Addr

	lastWriteNano        int64
	lastActivityNano     int64
	lastInboundNano      int64
	lastBlackholeHopNano int64
	nextSTUNConsentNano  int64

	backupMu         sync.Mutex
	backupMinPort    uint16
	backupMaxPort    uint16
	backupBucket     time.Duration
	backupStep       int64
	backupActiveAddr net.Addr
	sched                mediaSchedule
	nowFunc              func() time.Time
	disableAutoKeepalive bool

	sessionMu        sync.Mutex
	iceUsername      string
	prevICEUsername  string
	icePriority      uint32
	iceControlling   uint64
	sessionStarted   time.Time
	rotationInterval time.Duration

	stunMu       sync.Mutex
	stunAckCh    chan struct{}
	stunErrCh    chan error
	stunReqTxnID [stun.TransactionIDSize]byte
	stunHasReqID bool

	keySwapMu sync.RWMutex
	srtp      atomic.Pointer[srtpPair]

	clientDTLSDemux atomic.Pointer[dtlsDemuxConn]
	dtlsMu          sync.Mutex
	dtlsAttempt     *dtlsAttempt
	dtlsReady       uint32
	dtlsHopEpoch    uint64
	dtlsRemote      atomic.Value // string

	markerTimerMu sync.Mutex
	markerTimer   *time.Timer
	activeDTLS      *dtls.Conn

	firstDTLSOnce sync.Once
	firstDTLSCh   chan struct{}

	ctx       context.Context
	cancel    context.CancelFunc
	closeCh   chan struct{}
	closeOnce sync.Once

	wireTracer *liveWireTracer
	onKeys     func(addr string, tx, rx *srtpContext) // unexported test hook
}

func (c *ClientPacketConn) now() time.Time {
	return nowOrDefault(c.nowFunc)
}

func (c *ClientPacketConn) currentHopEpoch() uint64 {
	if c.hopProvider == nil {
		return 0
	}
	ep, _ := c.hopProvider.HopState()
	return ep
}

func (c *ClientPacketConn) currentDTLSRemote() string {
	v := c.dtlsRemote.Load()
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (c *ClientPacketConn) armMarkerTimer(addr net.Addr) {
	c.markerTimerMu.Lock()
	if c.markerTimer != nil {
		c.markerTimer.Stop()
	}
	c.markerTimer = time.AfterFunc(c.media.persona.markerDuration(), func() {
		c.flushVideoMarker(addr)
	})
	c.markerTimerMu.Unlock()
}

func (c *ClientPacketConn) stopMarkerTimer() {
	c.markerTimerMu.Lock()
	if c.markerTimer != nil {
		c.markerTimer.Stop()
		c.markerTimer = nil
	}
	c.markerTimerMu.Unlock()
}

func (c *ClientPacketConn) flushVideoMarker(addr net.Addr) {
	if c.media.isFrameClosed() {
		return
	}
	explicitTrue := true
	_ = c.sendWrappedRTP(nil, addr, false, true, &explicitTrue, true, false)
}

var (
	_ net.PacketConn    = (*ClientPacketConn)(nil)
	_ udpLikePacketConn = (*ClientPacketConnUDP)(nil)
)

type ClientPacketConnUDP struct {
	*ClientPacketConn
	UDPConn udpLikePacketConn
}

func WrapClientPacketConn(conn net.PacketConn) net.PacketConn {
	return WrapClientPacketConnWithConfig(conn, ClientConfig{})
}

// WrapClientPacketConnWithConfig wraps conn with configured per-credential STUN authentication
// and DTLS-SRTP per-session EKM key derivation.
func WrapClientPacketConnWithConfig(conn net.PacketConn, cfg ClientConfig) net.PacketConn {
	return wrapClientPacketConnCustom(conn, cfg, nil, false)
}

func wrapClientPacketConnCustom(conn net.PacketConn, cfg ClientConfig, nowFn func() time.Time, disableAutoKeepalive bool) net.PacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	var hopProv hopStateProvider
	if hp, ok := conn.(hopStateProvider); ok {
		hopProv = hp
	}
	var wireTracer *liveWireTracer
	if tracePath, traceMax := resolveTraceConfig(cfg); tracePath != "" {
		wireTracer = newLiveWireTracer(tracePath, traceMax)
		conn = wrapWithLiveWireTap(conn, wireTracer)
	}
	var personaSeed []byte
	if cfg.STUNSecret != "" {
		var clientSalt [16]byte
		_, _ = rand.Read(clientSalt[:])
		personaSeed = append([]byte(cfg.STUNSecret+":"), clientSalt[:]...)
	}
	persona := deriveCallPersona(personaSeed)

	cpc := &ClientPacketConn{
		Conn:                 conn,
		hopProvider:          hopProv,
		wireTracer:           wireTracer,
		serverVideoSSRC:      0xDEADBEEF,
		stunSecret:           cfg.STUNSecret,
		readBuf:              make([]byte, udpBufferSize),
		nowFunc:              nowFn,
		disableAutoKeepalive: disableAutoKeepalive,
		icePriority:          randomICEHostPriority(),
		iceControlling:       randomICETiebreaker(),
		sessionStarted:       nowOrDefault(nowFn),
		rotationInterval:     persona.initialRotationInterval(),
		firstDTLSCh:          make(chan struct{}),
		ctx:                  ctx,
		cancel:               cancel,
		closeCh:              make(chan struct{}),
	}
	cpc.media.persona = persona
	cpc.sched.persona = persona
	cpc.media.rotate()

	go cpc.keepaliveWorker()

	if udpConn, ok := conn.(udpLikePacketConn); ok {
		return &ClientPacketConnUDP{
			ClientPacketConn: cpc,
			UDPConn:          udpConn,
		}
	}
	return cpc
}

func (c *ClientPacketConn) getICECredentials() (username string, priority uint32, controlling uint64) {
	c.sessionMu.Lock()
	if c.iceUsername == "" {
		c.iceUsername = randomICEUsername()
	}
	if c.icePriority == 0 {
		c.icePriority = randomICEHostPriority()
	}
	if c.iceControlling == 0 {
		c.iceControlling = randomICETiebreaker()
	}
	username = c.iceUsername
	priority = c.icePriority
	controlling = c.iceControlling
	c.sessionMu.Unlock()
	return username, priority, controlling
}

func (c *ClientPacketConn) getICEUsername() string {
	u, _, _ := c.getICECredentials()
	return u
}

// RotateSession performs seamless in-band call segmentation (ICE Restart simulation).
// Generates fresh SSRCs, randomizes sequence numbers and timestamps so DPI sees a new call session.
func (c *ClientPacketConn) RotateSession() {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()

	var jitterByte [1]byte
	_, _ = rand.Read(jitterByte[:])
	c.media.rotate()
	if c.iceUsername != "" {
		c.prevICEUsername = c.iceUsername
	}
	c.iceUsername = randomICEUsername()
	c.icePriority = randomICEHostPriority()
	c.iceControlling = randomICETiebreaker()

	c.sessionStarted = c.now()
	// Next rotation with persona-tuned jitter
	c.rotationInterval = c.media.persona.nextRotationInterval(jitterByte[0])
}

func (c *ClientPacketConn) keepaliveWorker() {
	var hopCh <-chan struct{}
	if c.hopProvider != nil {
		_, hopCh = c.hopProvider.HopState()
	}

	ready := false
	for !ready {
		select {
		case <-c.closeCh:
			return
		case <-c.firstDTLSCh:
			ready = true
		case <-hopCh:
			if c.hopProvider != nil {
				_, hopCh = c.hopProvider.HopState()
			}
			c.remoteAddrMu.RLock()
			rAddr := c.remoteAddr
			c.remoteAddrMu.RUnlock()
			if rAddr != nil && c.ctx.Err() == nil {
				_ = c.ensureConnected(rAddr)
				go func(a net.Addr) {
					_ = c.SendSTUNConsentCheck(a)
				}(rAddr)
			}
		}
	}

	initNs := c.now().UnixNano()
	c.sched.init(initNs)
	atomic.CompareAndSwapInt64(&c.nextSTUNConsentNano, 0, initNs+int64(randRange(4200, 6800))*int64(time.Millisecond))

	audioTicker := time.NewTicker(20 * time.Millisecond)
	rtcpTicker := time.NewTicker(250 * time.Millisecond)
	defer audioTicker.Stop()
	defer rtcpTicker.Stop()

	for {
		select {
		case <-c.closeCh:
			return
		case <-hopCh:
			if c.hopProvider != nil {
				_, hopCh = c.hopProvider.HopState()
			}
			c.remoteAddrMu.RLock()
			rAddr := c.remoteAddr
			c.remoteAddrMu.RUnlock()
			if rAddr != nil && c.ctx.Err() == nil {
				_ = c.ensureConnected(rAddr)
				go func(a net.Addr) {
					_ = c.SendSTUNConsentCheck(a)
				}(rAddr)
			}
		case <-audioTicker.C:
			if c.disableAutoKeepalive {
				continue
			}
			if c.hopProvider != nil && c.currentHopEpoch() != atomic.LoadUint64(&c.dtlsHopEpoch) {
				c.remoteAddrMu.RLock()
				curRAddr := c.remoteAddr
				c.remoteAddrMu.RUnlock()
				if curRAddr != nil {
					_ = c.ensureConnected(curRAddr)
				}
			}
			c.remoteAddrMu.RLock()
			rAddr := c.remoteAddr
			c.remoteAddrMu.RUnlock()
			if rAddr == nil {
				continue
			}

			now := c.now()
			nowNs := now.UnixNano()
			lastActive := atomic.LoadInt64(&c.lastActivityNano)
			isActive := lastActive != 0 && nowNs-lastActive < int64(2500*time.Millisecond)

			if c.sched.shouldSendAudioKeepalive(&c.media, nowNs, isActive) {
				if err := c.sendWrappedRTP(nil, rAddr, true, false, nil, false, false); errors.Is(err, net.ErrClosed) {
					return
				}
			}
			if lastActive != 0 && c.sched.shouldSendVideoKeepalive(nowNs, isActive) {
				if err := c.sendWrappedRTP(nil, rAddr, false, false, nil, true, false); errors.Is(err, net.ErrClosed) {
					return
				}
			}
		case <-rtcpTicker.C:
			// 1. Check if it's time for dynamic call session rotation (ICE restart simulation)
			c.sessionMu.Lock()
			timeSince := c.now().Sub(c.sessionStarted)
			interval := c.rotationInterval
			c.sessionMu.Unlock()
			if timeSince > interval {
				c.RotateSession()
			}

			if c.disableAutoKeepalive {
				continue
			}
			if c.hopProvider != nil && c.currentHopEpoch() != atomic.LoadUint64(&c.dtlsHopEpoch) {
				c.remoteAddrMu.RLock()
				curRAddr := c.remoteAddr
				c.remoteAddrMu.RUnlock()
				if curRAddr != nil {
					_ = c.ensureConnected(curRAddr)
				}
			}

			// 2. Periodic RFC 7675 STUN Consent Freshness + RFC 3550/5506/8888 SRTCP & TWCC
			c.remoteAddrMu.RLock()
			rAddr := c.remoteAddr
			c.remoteAddrMu.RUnlock()

			if rAddr != nil {
				now := c.now()
				nowNs := now.UnixNano()
				lastActive := atomic.LoadInt64(&c.lastActivityNano)
				isActive := lastActive != 0 && nowNs-lastActive < int64(2500*time.Millisecond)

				nextConsent := atomic.LoadInt64(&c.nextSTUNConsentNano)
				if nextConsent != 0 && nowNs >= nextConsent {
					consentGap := int64(randRange(9500, 15500)) * int64(time.Millisecond)
					if isActive {
						consentGap = int64(randRange(4200, 6800)) * int64(time.Millisecond)
					}
					if atomic.CompareAndSwapInt64(&c.nextSTUNConsentNano, nextConsent, nowNs+consentGap) {
						if err := c.SendSTUNConsentCheck(rAddr); errors.Is(err, net.ErrClosed) {
							return
						}
					}
				}

				c.keySwapMu.RLock()
				pair := c.srtp.Load()
				var twccPkt, srPkt []byte
				if pair != nil && pair.tx != nil {
					twccPkt, srPkt = c.sched.popScheduledControl(&c.media, now, isActive, pair.tx)
				}
				c.keySwapMu.RUnlock()
				if err := writeControlPair(c.Conn, rAddr, twccPkt, srPkt); errors.Is(err, net.ErrClosed) {
					return
				}
			}
		}
	}
}

func (c *ClientPacketConn) handleIncomingSTUNResponse(msg *stun.Message) {
	if msg.Type != stun.BindingSuccess && msg.Type != stun.BindingError {
		return
	}
	if msg.Type == stun.BindingSuccess && c.stunSecret != "" {
		if !msg.Contains(stun.AttrMessageIntegrity) {
			// Reject forged STUN Binding responses stripped of Message-Integrity by active MITM / GFW
			return
		}
		if stun.NewShortTermIntegrity(c.stunSecret).Check(msg) != nil {
			return
		}
	}

	c.stunMu.Lock()
	ackCh := c.stunAckCh
	errCh := c.stunErrCh
	reqID := c.stunReqTxnID
	hasReq := c.stunHasReqID
	c.stunMu.Unlock()

	if msg.Type == stun.BindingSuccess {
		c.noteValidInbound(c.now().UnixNano())
		if ackCh != nil && (!hasReq || msg.TransactionID == reqID) {
			select {
			case ackCh <- struct{}{}:
			default:
			}
		}
		return
	}

	if errCh != nil && hasReq && msg.TransactionID == reqID {
		var codeAttr stun.ErrorCodeAttribute
		if codeAttr.GetFrom(msg) == nil && codeAttr.Code == stun.CodeUnauthorized {
			select {
			case errCh <- errors.New("webrtc: stun authentication failed (401 Unauthorized)"):
			default:
			}
		}
	}
}

func (c *ClientPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		c.readMutex.Lock()
		n, addr, err = c.Conn.ReadFrom(c.readBuf)
		if n <= 0 || err != nil {
			c.readMutex.Unlock()
			return n, addr, err
		}

		raw := c.readBuf[:n]
		firstByte := raw[0]

		// 1. Check for incoming STUN Binding Success / Error (RFC 5389 / 7675 Consent)
		if n >= 20 && stun.IsMessage(raw) {
			pktCopy := make([]byte, len(raw))
			copy(pktCopy, raw)
			c.readMutex.Unlock()

			msg := new(stun.Message)
			msg.Raw = pktCopy
			if dErr := msg.Decode(); dErr == nil {
				c.handleIncomingSTUNResponse(msg)
			}
			continue
		}

		// 2. DTLS 1.2 Handshake & ChangeCipherSpec (RFC 7983: 20..63)
		if isDTLSPacket(raw) {
			if demux := c.clientDTLSDemux.Load(); demux != nil {
				pktCopy := make([]byte, len(raw))
				copy(pktCopy, raw)
				select {
				case demux.inCh <- pktCopy:
				default:
				}
			}
			c.readMutex.Unlock()
			continue
		}

		// 3. True WebRTC Packet (0x80..0xBF) — strictly fail closed until DTLS-SRTP keys exist
		if firstByte >= 0x80 && firstByte <= 0xBF && n >= rtpHeaderLen {
			pair := c.srtp.Load()
			if pair == nil || pair.rx == nil {
				c.readMutex.Unlock()
				continue
			}

			// Check if incoming packet is RTCP (PT 200..206)
			pt := raw[1] & 0x7F
			if pt >= 72 && pt <= 78 || (raw[1] >= 200 && raw[1] <= 206) {
				now := c.now()
				serverSSRC, ok := handleIncomingSRTCP(&c.media, raw, now, pair.rx, pair.prevRx, pair.prevRxUntilNs)
				if ok {
					c.noteValidInbound(now.UnixNano())
				}
				if ok && serverSSRC != 0 && serverSSRC != atomic.LoadUint32(&c.media.peerAudio.ssrc) {
					if cur := atomic.LoadUint32(&c.serverVideoSSRC); cur == 0 || cur == 0xDEADBEEF {
						atomic.StoreUint32(&c.serverVideoSSRC, serverSSRC)
					}
				}
				c.readMutex.Unlock()
				continue
			}

			now := c.now()
			nowNs := now.UnixNano()
			payloadLen, peerSSRC, peerSeq, ok := unwrapRTPPacketWithFrag(p, raw, pair.rx, pair.prevRx, &c.media.fragReasm, nowNs, pair.prevRxUntilNs)
			if !ok {
				c.readMutex.Unlock()
				continue
			}
			c.noteValidInbound(nowNs)

			isVideo := pt == PayloadTypeVP8Video || pt == 96
			if isVideo && peerSSRC != 0 {
				atomic.StoreUint32(&c.serverVideoSSRC, peerSSRC)
			}
			if payloadLen > 0 {
				atomic.StoreInt64(&c.lastActivityNano, nowNs)
			}
			peerTS := binary.BigEndian.Uint32(raw[4:8])
			queued := c.media.recordPeerRTP(peerSSRC, peerSeq, peerTS, isVideo, raw, now)
			var dynTWCC []byte
			if !c.disableAutoKeepalive && queued >= 16 {
				c.keySwapMu.RLock()
				txPair := c.srtp.Load()
				if txPair != nil && txPair.tx != nil {
					dynTWCC = c.sched.maybeDynamicTWCC(&c.media, queued, nowNs, txPair.tx)
				}
				c.keySwapMu.RUnlock()
			}

			c.readMutex.Unlock()
			if len(dynTWCC) > 0 {
				_, _ = c.Conn.WriteTo(dynTWCC, addr)
			}
			if payloadLen > 0 {
				return payloadLen, addr, nil
			}

			// Pure padding / Opus CN / VP8 temporal keepalive packet, silently absorbed
			continue
		}

		// Drop unmasked non-WebRTC UDP datagrams instead of returning raw junk
		c.readMutex.Unlock()
	}
}

// Connect establishes STUN + DTLS 1.2 transport eagerly before first media transmission.
func (c *ClientPacketConn) Connect(addr net.Addr) {
	if addr != nil {
		_ = c.ensureConnected(addr)
	}
}

// SendRTCPCompound emits an RFC 7714 Compound SRTCP packet (Video SR + SDES + optional TWCC) to addr.
func (c *ClientPacketConn) SendRTCPCompound(addr net.Addr, includeFeedback bool) error {
	if addr == nil {
		return nil
	}
	if err := c.ensureConnected(addr); err != nil {
		return err
	}
	c.keySwapMu.RLock()
	pair := c.srtp.Load()
	if pair == nil || pair.tx == nil {
		c.keySwapMu.RUnlock()
		return errSRTPNotReady
	}
	pkt := buildSRTCPCompoundReport(&c.media, c.now(), false, includeFeedback, pair.tx)
	c.keySwapMu.RUnlock()
	if len(pkt) == 0 {
		return errSRTPNotReady
	}
	_, err := c.Conn.WriteTo(pkt, c.applyBackupAddr(addr))
	return err
}

// SendAudioRTCPCompound emits an RFC 7714 Compound SRTCP packet for the audio SSRC (Audio SR + SDES).
func (c *ClientPacketConn) SendAudioRTCPCompound(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	if err := c.ensureConnected(addr); err != nil {
		return err
	}
	c.keySwapMu.RLock()
	pair := c.srtp.Load()
	if pair == nil || pair.tx == nil {
		c.keySwapMu.RUnlock()
		return errSRTPNotReady
	}
	pkt := buildSRTCPCompoundReport(&c.media, c.now(), true, false, pair.tx)
	c.keySwapMu.RUnlock()
	if len(pkt) == 0 {
		return errSRTPNotReady
	}
	_, err := c.Conn.WriteTo(pkt, c.applyBackupAddr(addr))
	return err
}

// SendTWCCFeedback emits a standalone RFC 5506 Reduced-Size SRTCP RTPFB Transport-CC packet (PT=205, FMT=15).
func (c *ClientPacketConn) SendTWCCFeedback(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	if err := c.ensureConnected(addr); err != nil {
		return err
	}
	c.keySwapMu.RLock()
	pair := c.srtp.Load()
	var pkt []byte
	if pair != nil && pair.tx != nil {
		pkt = buildSRTCPTransportCCFeedback(&c.media, pair.tx)
	}
	c.keySwapMu.RUnlock()
	if len(pkt) > 0 {
		_, err := c.Conn.WriteTo(pkt, c.applyBackupAddr(addr))
		return err
	}
	return nil
}

// SendSTUNConsentCheck emits a periodic RFC 7675 ICE consent freshness STUN Binding Request.
func (c *ClientPacketConn) SendSTUNConsentCheck(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	if err := c.ensureConnected(addr); err != nil {
		return err
	}
	iceUser, icePri, iceCtrl := c.getICECredentials()
	req, err := buildSTUNBindingRequestWithICE(iceUser, c.stunSecret, icePri, iceCtrl)
	if err != nil {
		return err
	}
	_, err = c.Conn.WriteTo(req, c.applyBackupAddr(addr))
	return err
}

func (c *ClientPacketConn) ensureConnected(addr net.Addr) error {
	if addr == nil {
		return errors.New("webrtc: nil remote address")
	}
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}

	c.remoteAddrMu.Lock()
	c.remoteAddr = addr
	c.remoteAddrMu.Unlock()

	addrKey := addr.String()
	targetEpoch := c.currentHopEpoch()

	// In WebRTC Connection Migration / Port Hopping, once DTLS handshake is completed and SRTP keys
	// are established, destination port changes preserve the existing session and cipher keys
	// without tearing down the crypto context or incurring observable 30-second re-handshake spikes.
	if atomic.LoadUint32(&c.dtlsReady) == 1 && c.srtp.Load() != nil {
		if atomic.LoadUint64(&c.dtlsHopEpoch) != targetEpoch {
			atomic.StoreUint64(&c.dtlsHopEpoch, targetEpoch)
			c.dtlsRemote.Store(addrKey)
			c.sessionMu.Lock()
			if c.iceUsername == "" {
				c.iceUsername = randomICEUsername()
			}
			if c.icePriority == 0 {
				c.icePriority = randomICEHostPriority()
			}
			if c.iceControlling == 0 {
				c.iceControlling = randomICETiebreaker()
			}
			iceUser := c.iceUsername
			prevUser := c.prevICEUsername
			icePri := c.icePriority
			iceCtrl := c.iceControlling
			c.sessionMu.Unlock()
			// If RotateSession ran just before this hop, migrate with the previously
			// registered username first, then rebind the session to the rotated username.
			if prevUser != "" && prevUser != iceUser {
				if req, err := buildSTUNBindingRequestWithICE(prevUser, c.stunSecret, icePri, iceCtrl); err == nil {
					_, _ = c.Conn.WriteTo(req, addr)
				}
			}
			if req, err := buildSTUNBindingRequestWithICE(iceUser, c.stunSecret, icePri, iceCtrl); err == nil {
				_, _ = c.Conn.WriteTo(req, addr)
			}
		}
		return nil
	}

	c.dtlsMu.Lock()
	if c.ctx.Err() != nil {
		c.dtlsMu.Unlock()
		return net.ErrClosed
	}
	targetEpoch = c.currentHopEpoch()
	if atomic.LoadUint32(&c.dtlsReady) == 1 &&
		atomic.LoadUint64(&c.dtlsHopEpoch) == targetEpoch &&
		c.currentDTLSRemote() == addrKey &&
		c.srtp.Load() != nil {
		c.dtlsMu.Unlock()
		return nil
	}
	if cur := c.dtlsAttempt; cur != nil && cur.epoch == targetEpoch && cur.remote == addrKey {
		c.dtlsMu.Unlock()
		select {
		case <-cur.done:
			return cur.err
		case <-c.ctx.Done():
			return net.ErrClosed
		}
	}
	if oldCur := c.dtlsAttempt; oldCur != nil && oldCur.cancel != nil {
		oldCur.cancel()
	}

	attemptCtx, attemptCancel := context.WithCancel(c.ctx)
	attempt := &dtlsAttempt{
		epoch:  targetEpoch,
		remote: addrKey,
		done:   make(chan struct{}),
		cancel: attemptCancel,
	}
	c.dtlsAttempt = attempt
	c.dtlsMu.Unlock()

	err := c.performHandshake(attemptCtx, addr, attempt)

	attemptCancel()
	c.dtlsMu.Lock()
	attempt.err = err
	if c.dtlsAttempt == attempt {
		c.dtlsAttempt = nil
	}
	close(attempt.done)
	c.dtlsMu.Unlock()

	return err
}

func (c *ClientPacketConn) performHandshake(attemptCtx context.Context, addr net.Addr, attempt *dtlsAttempt) error {
	// 1. Send authentic STUN Binding Request probe with derived per-credential short-term integrity.
	iceUser, icePri, iceCtrl := c.getICECredentials()
	stunRaw, sErr := buildSTUNBindingRequestWithICE(iceUser, c.stunSecret, icePri, iceCtrl)
	if sErr != nil {
		return fmt.Errorf("webrtc: build STUN request: %w", sErr)
	}
	if len(stunRaw) < 20 {
		return errors.New("webrtc: invalid STUN probe length")
	}

	ackCh := make(chan struct{}, 1)
	errCh := make(chan error, 1)
	var txnID [stun.TransactionIDSize]byte
	copy(txnID[:], stunRaw[8:20])

	c.stunMu.Lock()
	c.stunAckCh = ackCh
	c.stunErrCh = errCh
	c.stunReqTxnID = txnID
	c.stunHasReqID = true
	c.stunMu.Unlock()

	defer func() {
		c.stunMu.Lock()
		if c.stunReqTxnID == txnID {
			c.stunAckCh = nil
			c.stunErrCh = nil
			c.stunHasReqID = false
		}
		c.stunMu.Unlock()
	}()

	if _, wErr := c.Conn.WriteTo(stunRaw, addr); wErr != nil {
		return wErr
	}

	// RFC 8445 / RFC 8827 State Machine: wait for STUN Binding Success before DTLS ClientHello,
	// waking up in <1ms on loopback/LAN and allowing cellular 4G/5G RTT before retransmitting.
	stunTimer := time.NewTimer(250 * time.Millisecond)
	stunConfirmed := false
	select {
	case <-ackCh:
		stunConfirmed = true
	case stErr := <-errCh:
		stunTimer.Stop()
		return stErr
	case <-attemptCtx.Done():
		stunTimer.Stop()
		if c.ctx.Err() != nil {
			return net.ErrClosed
		}
		return attemptCtx.Err()
	case <-stunTimer.C:
	}
	stunTimer.Stop()

	if !stunConfirmed {
		if _, wErr := c.Conn.WriteTo(stunRaw, addr); wErr != nil {
			return wErr
		}
		stunRetryTimer := time.NewTimer(350 * time.Millisecond)
		select {
		case <-ackCh:
		case stErr := <-errCh:
			stunRetryTimer.Stop()
			return stErr
		case <-attemptCtx.Done():
			stunRetryTimer.Stop()
			if c.ctx.Err() != nil {
				return net.ErrClosed
			}
			return attemptCtx.Err()
		case <-stunRetryTimer.C:
		}
		stunRetryTimer.Stop()
	}

	// Add a small randomized ICE-like settle delay between the STUN gate and DTLS ClientHello
	// so the transition does not appear scripted (e.g. 1ms or 50ms delta).
	var jitterByte [1]byte
	_, _ = rand.Read(jitterByte[:])
	stunToDTLSDelay := time.Duration(95+(int(jitterByte[0])%116)) * time.Millisecond
	delayTimer := time.NewTimer(stunToDTLSDelay)
	select {
	case <-delayTimer.C:
	case <-attemptCtx.Done():
		delayTimer.Stop()
		if c.ctx.Err() != nil {
			return net.ErrClosed
		}
		return attemptCtx.Err()
	}

	// 2. Perform authentic DTLS 1.2 handshake using Pion DTLS (Chromium BoringSSL profile: GREASE, no ALPN, no DNS SNI)
	clientDemux := newDTLSDemuxConn(c.Conn, addr)
	if prevDemux := c.clientDTLSDemux.Swap(clientDemux); prevDemux != nil {
		prevDemux.Close()
	}

	// Pin ClientRandom and GREASE tuple per handshake so post-HelloVerifyRequest ClientHello retains them.
	pinnedRandom := randomHandshakeRandom()
	greaseCipher, greaseGroup, greaseExtFirst, greaseExtLast := pickGREASETuple()
	clientCert := getClientPionTLSCertificate()

	conn, dErr := dtls.ClientWithOptions(clientDemux, addr,
		dtls.WithInsecureSkipVerify(true),
		dtls.WithVerifyPeerCertificate(func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("webrtc dtls: peer presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("webrtc dtls: invalid peer certificate: %w", err)
			}
			if cert.PublicKeyAlgorithm != x509.ECDSA {
				return errors.New("webrtc dtls: peer certificate must be ECDSA")
			}
			now := time.Now()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return errors.New("webrtc dtls: peer certificate expired or not yet valid")
			}
			return nil
		}),
		dtls.WithCertificates(clientCert),
		dtls.WithCipherSuites(
			dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			dtls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			dtls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		),
		dtls.WithExtendedMasterSecret(dtls.RequestExtendedMasterSecret),
		dtls.WithFlightInterval(300*time.Millisecond),
		dtls.WithMTU(1100),
		dtls.WithSRTPProtectionProfiles(
			dtls.SRTP_AEAD_AES_128_GCM,
		),
		dtls.WithSignatureSchemes(
			tls.ECDSAWithP256AndSHA256,
			tls.PSSWithSHA256,
			tls.PKCS1WithSHA256,
			tls.ECDSAWithP384AndSHA384,
			tls.PSSWithSHA384,
			tls.PKCS1WithSHA384,
			tls.Ed25519,
		),
		dtls.WithClientHelloMessageHook(func(hello handshake.MessageClientHello) handshake.Message {
			hello.Random = pinnedRandom

			hello.CipherSuiteIDs = []uint16{
				greaseCipher, // RFC 8701 GREASE (BoringSSL style)
				0xC02B,       // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
				0xC02F,       // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
				0xCCA9,       // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
				0xCCA8,       // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
				0xC02C,       // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
				0xC030,       // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
				0xC009,       // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
				0xC013,       // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
				0xC00A,       // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
				0xC014,       // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
				0x009C,       // TLS_RSA_WITH_AES_128_GCM_SHA256
				0x009D,       // TLS_RSA_WITH_AES_256_GCM_SHA384
				0x002F,       // TLS_RSA_WITH_AES_128_CBC_SHA
				0x0035,       // TLS_RSA_WITH_AES_256_CBC_SHA
			}
			algs := signaturehash.Algorithms()
			bodyExts := make([]extension.Extension, 0, len(hello.Extensions)+4)
			var hasEMS, hasSigCert, hasRenegInfo bool
			for _, ext := range hello.Extensions {
				// Standard libwebrtc P2P DTLS-SRTP carries no DNS SNI and no ALPN extension
				if _, isSNI := ext.(*extension.ServerName); isSNI {
					continue
				}
				if _, isALPN := ext.(*extension.ALPN); isALPN {
					continue
				}
				switch e := ext.(type) {
				case *extension.SupportedEllipticCurves:
					curves := make([]elliptic.Curve, 0, 1+len(e.EllipticCurves))
					curves = append(curves, elliptic.Curve(greaseGroup))
					curves = append(curves, e.EllipticCurves...)
					e.EllipticCurves = curves
				case *extension.UseExtendedMasterSecret:
					hasEMS = true
				case *extension.SignatureAlgorithmsCert:
					hasSigCert = true
				case *extension.RenegotiationInfo:
					hasRenegInfo = true
				}
				bodyExts = append(bodyExts, ext)
			}
			if !hasEMS {
				bodyExts = append(bodyExts, &extension.UseExtendedMasterSecret{Supported: true})
			}
			if !hasSigCert {
				bodyExts = append(bodyExts, &extension.SignatureAlgorithmsCert{SignatureHashAlgorithms: algs})
			}
			if !hasRenegInfo {
				bodyExts = append(bodyExts, &extension.RenegotiationInfo{RenegotiatedConnection: 0})
			}
			// SessionTicket (RFC 5077, 0x0023) is sent by Chromium BoringSSL in DTLS 1.2 ClientHello
			bodyExts = append(bodyExts, &rawExtension{id: 0x0023})

			// Prefix & suffix RFC 8701 GREASE extensions matching BoringSSL layout
			finalExts := make([]extension.Extension, 0, len(bodyExts)+2)
			finalExts = append(finalExts, &rawExtension{id: greaseExtFirst})
			finalExts = append(finalExts, bodyExts...)
			finalExts = append(finalExts, &rawExtension{id: greaseExtLast, data: []byte{0x00}})
			hello.Extensions = finalExts
			return &hello
		}),
	)
	if dErr != nil {
		clientDemux.Close()
		c.clientDTLSDemux.CompareAndSwap(clientDemux, nil)
		return fmt.Errorf("webrtc: dtls client setup failed: %w", dErr)
	}

	hsCtx, hsCancel := context.WithTimeout(attemptCtx, 15*time.Second)
	hErr := conn.HandshakeContext(hsCtx)
	hsCancel()
	if hErr != nil {
		_ = conn.Close()
		clientDemux.Close()
		c.clientDTLSDemux.CompareAndSwap(clientDemux, nil)
		return fmt.Errorf("webrtc: dtls handshake failed: %w", hErr)
	}

	freshPair, kErr := deriveDTLSKeyPair(conn, true)
	if kErr != nil {
		_ = conn.Close()
		clientDemux.Close()
		c.clientDTLSDemux.CompareAndSwap(clientDemux, nil)
		return kErr
	}

	c.dtlsMu.Lock()
	if attemptCtx.Err() != nil || c.dtlsAttempt != attempt {
		c.dtlsMu.Unlock()
		_ = conn.Close()
		clientDemux.Close()
		c.clientDTLSDemux.CompareAndSwap(clientDemux, nil)
		if c.ctx.Err() != nil {
			return net.ErrClosed
		}
		return attemptCtx.Err()
	}

	c.keySwapMu.Lock()
	oldPair := c.srtp.Load()
	var prevRx *srtpContext
	var prevUntilNs int64
	if oldPair != nil && oldPair.rx != nil {
		prevRx = oldPair.rx
		prevUntilNs = c.now().UnixNano() + int64(15*time.Second)
	}
	newPair := &srtpPair{
		tx:            freshPair.tx,
		rx:            freshPair.rx,
		prevRx:        prevRx,
		prevRxUntilNs: prevUntilNs,
	}
	c.media.resetROCsForNewKeys()
	c.srtp.Store(newPair)
	c.keySwapMu.Unlock()

	atomic.StoreUint64(&c.dtlsHopEpoch, attempt.epoch)
	c.dtlsRemote.Store(attempt.remote)
	atomic.StoreUint32(&c.dtlsReady, 1)
	c.firstDTLSOnce.Do(func() {
		close(c.firstDTLSCh)
	})

	oldDTLS := c.activeDTLS
	c.activeDTLS = conn
	onKeys := c.onKeys
	c.dtlsMu.Unlock()

	if onKeys != nil {
		onKeys(addr.String(), newPair.tx, newPair.rx)
	}
	if c.wireTracer != nil {
		c.wireTracer.SetSRTPContexts(newPair.tx, newPair.rx, prevRx, prevUntilNs)
	}
	if oldDTLS != nil {
		go func() {
			_ = oldDTLS.Close()
		}()
	}

	go func(dtlsConn *dtls.Conn, demux *dtlsDemuxConn) {
		defer func() {
			_ = dtlsConn.Close()
			demux.Close()
			c.clientDTLSDemux.CompareAndSwap(demux, nil)
		}()
		buf := make([]byte, 1500)
		for {
			_ = dtlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
			rn, rErr := dtlsConn.Read(buf)
			if rErr != nil {
				var ne net.Error
				if errors.As(rErr, &ne) && ne.Timeout() && c.ctx.Err() == nil {
					continue
				}
				break
			}
			if rn == 0 {
				break
			}
		}
	}(conn, clientDemux)

	return nil
}

func (c *ClientPacketConn) sendWrappedRTP(p []byte, addr net.Addr, forceAudio bool, sameTS bool, explicitMarker *bool, videoKeepalive bool, updateActivity bool) error {
	c.keySwapMu.RLock()
	pair := c.srtp.Load()
	if pair == nil || pair.tx == nil {
		c.keySwapMu.RUnlock()
		return errSRTPNotReady
	}
	now := c.now()
	addr = c.applyBackupAddr(addr)
	isVideo, isMarker, err := wrapAndSendRTP(c.Conn, addr, p, &c.media, &c.sched, now, forceAudio, sameTS, explicitMarker, videoKeepalive, pair.tx)
	c.keySwapMu.RUnlock()
	if err == nil {
		if isVideo {
			if isMarker {
				c.stopMarkerTimer()
			} else {
				c.armMarkerTimer(addr)
			}
		}
		if updateActivity {
			nowNs := now.UnixNano()
			atomic.StoreInt64(&c.lastWriteNano, nowNs)
			atomic.StoreInt64(&c.lastActivityNano, nowNs)
		}
	}
	return err
}

func (c *ClientPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if err = c.ensureConnected(addr); err != nil {
		return 0, err
	}
	addr = c.maybeRecoverFromBlackhole(addr)

	nowNs := c.now().UnixNano()
	atomic.StoreInt64(&c.lastWriteNano, nowNs)
	hasPayload := len(p) > 0
	if hasPayload {
		atomic.StoreInt64(&c.lastActivityNano, nowNs)
	}

	if err = c.sendWrappedRTP(p, addr, !hasPayload, false, nil, false, hasPayload); err == nil {
		return len(p), nil
	}
	return 0, err
}

// WriteToVideoSlice sends an explicit VP8 video slice packet for frame-accurate pacing tests or slicers.
func (c *ClientPacketConn) WriteToVideoSlice(p []byte, addr net.Addr, marker bool, sameTS bool) (n int, err error) {
	if err = c.ensureConnected(addr); err != nil {
		return 0, err
	}
	addr = c.maybeRecoverFromBlackhole(addr)

	nowNs := c.now().UnixNano()
	atomic.StoreInt64(&c.lastWriteNano, nowNs)
	atomic.StoreInt64(&c.lastActivityNano, nowNs)

	if err = c.sendWrappedRTP(p, addr, false, sameTS, &marker, false, true); err == nil {
		return len(p), nil
	}
	return 0, err
}

// SendOpusKeepalive emits a padded, zero-payload encrypted Opus frame to maintain continuous 20ms pacing.
func (c *ClientPacketConn) SendOpusKeepalive(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	if err := c.ensureConnected(addr); err != nil {
		return err
	}
	return c.sendWrappedRTP(nil, addr, true, false, nil, false, false)
}

// SendVideoKeepalive emits a zero-payload encrypted VP8 temporal interframe to keep the video track alive during pauses.
func (c *ClientPacketConn) SendVideoKeepalive(addr net.Addr) error {
	if addr == nil {
		return nil
	}
	if err := c.ensureConnected(addr); err != nil {
		return err
	}
	return c.sendWrappedRTP(nil, addr, false, false, nil, true, false)
}

func (c *ClientPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.stopMarkerTimer()
		if c.cancel != nil {
			c.cancel()
		}
		close(c.closeCh)
		if demux := c.clientDTLSDemux.Swap(nil); demux != nil {
			demux.Close()
		}
		c.dtlsMu.Lock()
		conn := c.activeDTLS
		c.activeDTLS = nil
		c.dtlsMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		if c.wireTracer != nil {
			c.wireTracer.Close()
		}
	})
	return c.Conn.Close()
}

func (c *ClientPacketConn) LocalAddr() net.Addr                { return c.Conn.LocalAddr() }
func (c *ClientPacketConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(t) }
func (c *ClientPacketConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c *ClientPacketConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

func (c *ClientPacketConnUDP) SetReadBuffer(bytes int) error         { return c.UDPConn.SetReadBuffer(bytes) }
func (c *ClientPacketConnUDP) SetWriteBuffer(bytes int) error        { return c.UDPConn.SetWriteBuffer(bytes) }
func (c *ClientPacketConnUDP) SyscallConn() (syscall.RawConn, error) { return c.UDPConn.SyscallConn() }
