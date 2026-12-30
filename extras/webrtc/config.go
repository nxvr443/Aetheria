package webrtc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"

	"github.com/pion/dtls/v3/pkg/protocol/extension"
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
