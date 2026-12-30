package webrtc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/pion/dtls/v3"
)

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
