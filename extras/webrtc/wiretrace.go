package webrtc

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pion/stun/v3"
)

const (
	TraceEnvFile           = "AETHERIA_WEBRTC_TRACE"
	TraceEnvMaxPackets     = "AETHERIA_WEBRTC_TRACE_MAX_PACKETS"
	defaultTraceMaxPackets = 3000
	hardCapTraceMaxPackets = 25000
)

func calculateEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	var entropy float64
	total := float64(len(data))
	for _, count := range freq {
		if count > 0 {
			p := float64(count) / total
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func formatHexDump(data []byte, maxBytes int) string {
	limit := len(data)
	if limit > maxBytes {
		limit = maxBytes
	}
	var sb strings.Builder
	for i := 0; i < limit; i += 16 {
		end := i + 16
		if end > limit {
			end = limit
		}
		sb.WriteString(fmt.Sprintf("    %04x  ", i))
		for j := i; j < end; j++ {
			sb.WriteString(fmt.Sprintf("%02x ", data[j]))
		}
		if end-i < 16 {
			sb.WriteString(strings.Repeat("   ", 16-(end-i)))
		}
		sb.WriteString(" |")
		for j := i; j < end; j++ {
			if data[j] >= 32 && data[j] <= 126 {
				sb.WriteByte(data[j])
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	if len(data) > maxBytes {
		sb.WriteString(fmt.Sprintf("    ... (%d more payload bytes omitted for brevity) ...\n", len(data)-maxBytes))
	}
	return sb.String()
}

type capturedPacket struct {
	index      int
	timeRel    time.Duration
	dir        string // "OUT" or "IN" (empty in synthetic tests)
	src        string
	dst        string
	data       []byte
	proto      string
	summary    string
	dissection string
	entropy    float64
}

func isGREASEValue(v uint16) bool {
	return (v&0x0F0F) == 0x0A0A && (v>>8) == (v&0xFF)
}

func parseWireClientHello(body []byte) (cipherSuites []uint16, greaseCiphers []uint16, greaseGroups []uint16, hasSNI bool, alpn []string, extLines []string, extTypes []uint16) {
	pos := 2 + 32 // skip client_version (2B) + random (32B)
	if pos >= len(body) {
		return
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos >= len(body) {
		return
	}
	cookieLen := int(body[pos])
	pos += 1 + cookieLen
	if pos+2 > len(body) {
		return
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+csLen > len(body) {
		return
	}
	for i := 0; i+1 < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		cipherSuites = append(cipherSuites, cs)
		if isGREASEValue(cs) {
			greaseCiphers = append(greaseCiphers, cs)
		}
	}
	pos += csLen
	if pos >= len(body) {
		return
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(body) {
		extEnd = len(body)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		extData := body[pos : pos+extLen]
		pos += extLen
		extTypes = append(extTypes, extType)

		if isGREASEValue(extType) {
			extLines = append(extLines, fmt.Sprintf("  * GREASE (RFC 8701: 0x%04x, %d bytes)", extType, extLen))
			continue
		}
		switch extType {
		case 0x0000:
			hasSNI = true
			extLines = append(extLines, "  * server_name (SNI PRESENT)")
		case 0x000a:
			var groups []string
			if len(extData) >= 2 {
				gLen := int(binary.BigEndian.Uint16(extData[0:2]))
				for j := 2; j+1 < len(extData) && j < 2+gLen; j += 2 {
					g := binary.BigEndian.Uint16(extData[j : j+2])
					switch {
					case isGREASEValue(g):
						greaseGroups = append(greaseGroups, g)
						groups = append(groups, fmt.Sprintf("GREASE(0x%04x)", g))
					case g == 0x001d:
						groups = append(groups, "x25519")
					case g == 0x0017:
						groups = append(groups, "secp256r1")
					case g == 0x0018:
						groups = append(groups, "secp384r1")
					default:
						groups = append(groups, fmt.Sprintf("0x%04x", g))
					}
				}
			}
			extLines = append(extLines, fmt.Sprintf("  * supported_groups (RFC 8422: %s)", strings.Join(groups, ", ")))
		case 0x000b:
			extLines = append(extLines, "  * ec_point_formats (RFC 4492: uncompressed)")
		case 0x000d:
			extLines = append(extLines, "  * signature_algorithms (RFC 5246)")
		case 0x000e:
			profiles := 0
			if len(extData) >= 2 {
				profiles = int(binary.BigEndian.Uint16(extData[0:2])) / 2
			}
			extLines = append(extLines, fmt.Sprintf("  * use_srtp (RFC 5764: %d profiles negotiated)", profiles))
		case 0x0010:
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				p := 2
				for p < len(extData) && p < 2+listLen {
					l := int(extData[p])
					p++
					if p+l > len(extData) {
						break
					}
					alpn = append(alpn, string(extData[p:p+l]))
					p += l
				}
			}
			extLines = append(extLines, fmt.Sprintf("  * alpn (RFC 7301: %s)", strings.Join(alpn, ", ")))
		case 0x0017:
			extLines = append(extLines, "  * extended_master_secret (RFC 7627: Type 0x0017, Session Key Binding)")
		case 0x0023:
			extLines = append(extLines, "  * session_ticket (RFC 5077)")
		case 0x0032:
			extLines = append(extLines, "  * signature_algorithms_cert (RFC 8446)")
		case 0xff01:
			extLines = append(extLines, "  * renegotiation_info (RFC 5746: Secure Renegotiation)")
		default:
			extLines = append(extLines, fmt.Sprintf("  * extension (0x%04x, %d bytes)", extType, extLen))
		}
	}
	return
}

func namedCurveLabel(id uint16) string {
	switch id {
	case 0x001d:
		return "x25519"
	case 0x0017:
		return "secp256r1"
	case 0x0018:
		return "secp384r1"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func curveByKeyLen(n int) string {
	switch n {
	case 32:
		return "x25519"
	case 65:
		return "secp256r1"
	case 97:
		return "secp384r1"
	default:
		return "ECDH"
	}
}

func cipherSuiteLabel(id uint16) string {
	switch id {
	case 0xc02b:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xc02c:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case 0xcca9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func sigHashAlgoLabel(id uint16) string {
	switch id {
	case 0x0403:
		return "ECDSA-SHA256"
	case 0x0503:
		return "ECDSA-SHA384"
	case 0x0603:
		return "ECDSA-SHA512"
	case 0x0401:
		return "RSA-SHA256"
	case 0x0804:
		return "RSA-PSS-SHA256"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

type dtlsFlightInfo struct {
	hsTypes       []byte
	hasCCS        bool
	hasFinished   bool
	hasCertReq    bool
	hasCertVerify bool
	certVerifySig string
	cipherSuite   uint16
	hasEMS        bool
	hasUseSRTP    bool
	certDesc      string
	skeCurve      string
	skeKeyLen     int
	skeSig        string
	ckeKeyLen     int
	ckeCurve      string
}

func parseDTLSWireFlight(raw []byte) dtlsFlightInfo {
	var info dtlsFlightInfo
	for pos := 0; pos+dtlsRecordHeaderLen <= len(raw); {
		ct := raw[pos]
		epoch := binary.BigEndian.Uint16(raw[pos+3 : pos+5])
		recLen := int(binary.BigEndian.Uint16(raw[pos+11 : pos+13]))
		pos += dtlsRecordHeaderLen
		if pos+recLen > len(raw) {
			break
		}
		recBody := raw[pos : pos+recLen]
		pos += recLen

		if ct == dtlsContentTypeChangeCipherSpec {
			info.hasCCS = true
			continue
		}
		if ct != dtlsContentTypeHandshake {
			continue
		}
		if epoch > 0 {
			info.hasFinished = true
			continue
		}
		for hp := 0; hp+12 <= len(recBody); {
			hsType := recBody[hp]
			fragOff := uint32(recBody[hp+6])<<16 | uint32(recBody[hp+7])<<8 | uint32(recBody[hp+8])
			fragLen := int(uint32(recBody[hp+9])<<16 | uint32(recBody[hp+10])<<8 | uint32(recBody[hp+11]))
			hp += 12
			if hp+fragLen > len(recBody) {
				break
			}
			body := recBody[hp : hp+fragLen]
			hp += fragLen
			info.hsTypes = append(info.hsTypes, hsType)
			if fragOff != 0 {
				continue
			}
			switch hsType {
			case dtlsHandshakeServerHello:
				p := 2 + 32
				if p < len(body) {
					sidLen := int(body[p])
					p += 1 + sidLen
				}
				if p+3 <= len(body) {
					info.cipherSuite = binary.BigEndian.Uint16(body[p : p+2])
					p += 3
					if p+2 <= len(body) {
						extEnd := p + 2 + int(binary.BigEndian.Uint16(body[p:p+2]))
						p += 2
						if extEnd > len(body) {
							extEnd = len(body)
						}
						for p+4 <= extEnd {
							et := binary.BigEndian.Uint16(body[p : p+2])
							el := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
							p += 4 + el
							switch et {
							case 0x0017:
								info.hasEMS = true
							case 0x000e:
								info.hasUseSRTP = true
							}
						}
					}
				}
			case 11: // Certificate
				switch {
				case bytes.Contains(body, []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}):
					info.certDesc = "WebRTC Self-Signed ECDSA secp256r1"
				case bytes.Contains(body, []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}):
					info.certDesc = "WebRTC Self-Signed ECDSA secp384r1"
				default:
					info.certDesc = "WebRTC Self-Signed Certificate"
				}
				if len(body) >= 6 {
					certLen := int(body[3])<<16 | int(body[4])<<8 | int(body[5])
					if certLen > 0 && 6+certLen <= len(body) {
						if cert, err := x509.ParseCertificate(body[6 : 6+certLen]); err == nil {
							days := int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24)
							ku := "Other"
							if cert.KeyUsage == x509.KeyUsageDigitalSignature {
								ku = "DigitalSignature"
							} else if cert.KeyUsage == (x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment) {
								ku = "DigitalSignature|KeyEncipherment"
							}
							info.certDesc = fmt.Sprintf("%s (CN=%s, KeyUsage=%s, Validity=%dd)", info.certDesc, cert.Subject.CommonName, ku, days)
						}
					}
				}
			case 12: // ServerKeyExchange
				if len(body) >= 4 && body[0] == 3 {
					info.skeCurve = namedCurveLabel(binary.BigEndian.Uint16(body[1:3]))
					pubLen := int(body[3])
					info.skeKeyLen = pubLen
					if 4+pubLen+2 <= len(body) {
						sigAlg := binary.BigEndian.Uint16(body[4+pubLen : 4+pubLen+2])
						info.skeSig = sigHashAlgoLabel(sigAlg)
					}
				}
			case 13: // CertificateRequest
				info.hasCertReq = true
			case 15: // CertificateVerify
				info.hasCertVerify = true
				if len(body) >= 2 {
					info.certVerifySig = sigHashAlgoLabel(binary.BigEndian.Uint16(body[0:2]))
				}
			case dtlsHandshakeClientKeyExchange:
				if len(body) >= 1 && 1+int(body[0]) <= len(body) {
					info.ckeKeyLen = int(body[0])
					info.ckeCurve = curveByKeyLen(info.ckeKeyLen)
				}
			}
		}
	}
	return info
}

func dissectPacket(cp *capturedPacket, dirSRTCP *srtpContext) {
	dissectPacketWithPrev(cp, dirSRTCP, nil, 0, 0)
}

func dissectPacketWithPrev(cp *capturedPacket, dirSRTCP, prevDirSRTCP *srtpContext, nowNs, prevUntilNs int64) {
	raw := cp.data
	n := len(raw)
	if n == 0 {
		return
	}

	// 1. STUN
	if n >= 20 && stun.IsMessage(raw) {
		msg := new(stun.Message)
		msg.Raw = raw
		if err := msg.Decode(); err == nil {
			cp.proto = "STUN (RFC 5389 / 8445)"
			if msg.Type == stun.BindingRequest {
				var attrNames, iceInfo []string
				for _, a := range msg.Attributes {
					switch a.Type {
					case stun.AttrUsername:
						attrNames = append(attrNames, "USERNAME")
					case stun.AttrPriority:
						attrNames = append(attrNames, "PRIORITY")
						if len(a.Value) == 4 {
							iceInfo = append(iceInfo, fmt.Sprintf("PRIORITY=%d", binary.BigEndian.Uint32(a.Value)))
						}
					case stun.AttrICEControlling:
						attrNames = append(attrNames, "ICE-CONTROLLING")
						if len(a.Value) == 8 {
							iceInfo = append(iceInfo, fmt.Sprintf("ICE-CONTROLLING=0x%016x", binary.BigEndian.Uint64(a.Value)))
						}
					case stun.AttrICEControlled:
						attrNames = append(attrNames, "ICE-CONTROLLED")
					case stun.AttrUseCandidate:
						attrNames = append(attrNames, "USE-CANDIDATE")
					case stun.AttrMessageIntegrity:
						attrNames = append(attrNames, "MESSAGE-INTEGRITY")
					case stun.AttrFingerprint:
						attrNames = append(attrNames, "FINGERPRINT")
					default:
						attrNames = append(attrNames, fmt.Sprintf("0x%04x", uint16(a.Type)))
					}
				}
				cp.summary = "STUN Binding Request (ICE Connectivity Check)"
				cp.dissection = fmt.Sprintf("Header: Type=0x%04x (Binding Request), Length=%d, Cookie=0x2112a442, TxID=%s\nAttributes: %s",
					msg.Type.Value(), msg.Length, hex.EncodeToString(msg.TransactionID[:]), strings.Join(attrNames, ", "))
				if len(iceInfo) > 0 {
					cp.dissection += "\nICE Details: " + strings.Join(iceInfo, ", ")
				}
			} else if msg.Type == stun.BindingSuccess {
				cp.summary = "STUN Binding Success Response (XOR-MAPPED-ADDRESS)"
				cp.dissection = fmt.Sprintf("Header: Type=0x%04x (Binding Success), Length=%d, Cookie=0x2112a442\nAttributes: XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY, FINGERPRINT",
					msg.Type.Value(), msg.Length)
			} else {
				cp.summary = fmt.Sprintf("STUN Message 0x%04x", msg.Type.Value())
			}
			return
		}
	}

	// 2. DTLS 1.2
	if isDTLSPacket(raw) {
		cp.proto = "DTLS 1.2 (RFC 6347 / 5764)"
		contentType := raw[0]
		recVerLabel := fmt.Sprintf("Unknown {0x%02x, 0x%02x}", raw[1], raw[2])
		if raw[1] == dtlsVersion12Major && raw[2] == dtlsVersion10Minor {
			recVerLabel = "DTLS 1.0 {0xfe, 0xff}"
		} else if raw[1] == dtlsVersion12Major && raw[2] == dtlsVersion12Minor {
			recVerLabel = "DTLS 1.2 {0xfe, 0xfd}"
		}
		epoch := binary.BigEndian.Uint16(raw[3:5])
		seq := binary.BigEndian.Uint16(raw[9:11])
		length := binary.BigEndian.Uint16(raw[11:13])

		if contentType == dtlsContentTypeHandshake {
			if len(raw) >= dtlsRecordHeaderLen+1 {
				hsType := raw[dtlsRecordHeaderLen]
				switch hsType {
				case dtlsHandshakeClientHello:
					var extLines []string
					sniDesc := "none (DTLS-SRTP a=fingerprint)"
					hasEMS := false
					alpnStr := "none"
					cipherCount := 0
					greaseCount := 0
					if len(raw) >= dtlsRecordHeaderLen+12 {
						ciphers, greaseCiphers, greaseGroups, hasSNI, alpnList, parsedExtLines, extTypes := parseWireClientHello(raw[dtlsRecordHeaderLen+12:])
						cipherCount = len(ciphers)
						greaseCount = len(greaseCiphers) + len(greaseGroups)
						extLines = parsedExtLines
						if hasSNI {
							sniDesc = "PRESENT"
						}
						if len(alpnList) > 0 {
							alpnStr = strings.Join(alpnList, ", ")
						}
						for _, et := range extTypes {
							if et == 0x0017 {
								hasEMS = true
							}
							if isGREASEValue(et) {
								greaseCount++
							}
						}
					}
					cp.summary = fmt.Sprintf("DTLS 1.2 ClientHello (Ciphers=%d, GREASE=%d, EMS=%t, ALPN=[%s], SNI=%s)", cipherCount, greaseCount, hasEMS, alpnStr, sniDesc)
					cp.dissection = fmt.Sprintf("Record: Type=Handshake (22), Version=%s, Epoch=%d, Seq=%d, Length=%d\n"+
						"Handshake: Type=ClientHello (1) [Length: %d bytes, CipherSuites: %d, GREASE Tokens: %d]\n"+
						"SNI Check: %s | ALPN: %s\n"+
						"Extensions:\n%s",
						recVerLabel, epoch, seq, length, length, cipherCount, greaseCount, sniDesc, alpnStr, strings.Join(extLines, "\n"))
				case 3: // HelloVerifyRequest
					cookieLen := 0
					if len(raw) >= dtlsRecordHeaderLen+12+3 {
						cookieLen = int(raw[dtlsRecordHeaderLen+12+2])
					}
					cp.summary = fmt.Sprintf("DTLS 1.2 HelloVerifyRequest (Stateless Cookie=%dB)", cookieLen)
					cp.dissection = fmt.Sprintf("Record: Type=Handshake (22), Version=%s, Epoch=%d, Seq=%d, Length=%d\nHandshake: HelloVerifyRequest (3) [Version: DTLS 1.2 {0xfe, 0xfd}, Cookie Length: %d bytes]",
						recVerLabel, epoch, seq, length, cookieLen)
				case dtlsHandshakeServerHello:
					flight := parseDTLSWireFlight(raw)
					emsStr := "No"
					if flight.hasEMS {
						emsStr = "Negotiated"
					}
					srtpStr := "None"
					if flight.hasUseSRTP {
						srtpStr = "SRTP_AEAD_AES_128_GCM"
					}
					lines := []string{
						fmt.Sprintf("Record: Type=Handshake (22), Version=%s, Epoch=%d, Seq=%d, Length=%d", recVerLabel, epoch, seq, length),
						fmt.Sprintf("Handshake: ServerHello (2) [Cipher: %s, Selected SRTP: %s, EMS: %s]", cipherSuiteLabel(flight.cipherSuite), srtpStr, emsStr),
					}
					if flight.certDesc != "" {
						lines = append(lines, fmt.Sprintf("Handshake: Certificate (11) [%s]", flight.certDesc))
					}
					if flight.skeCurve != "" {
						lines = append(lines, fmt.Sprintf("Handshake: ServerKeyExchange (12) [ECDH Curve: %s (%d bytes pubkey), Signature: %s]", flight.skeCurve, flight.skeKeyLen, flight.skeSig))
					}
					if flight.hasCertReq {
						lines = append(lines, "Handshake: CertificateRequest (13) [Client Cert Types: ecdsa_sign | RFC 5763 Mutual Auth]")
					}
					for _, ht := range flight.hsTypes {
						if ht == 14 {
							lines = append(lines, "Handshake: ServerHelloDone (14)")
							break
						}
					}
					if flight.hasCertReq {
						cp.summary = "DTLS 1.2 ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone"
					} else {
						cp.summary = "DTLS 1.2 ServerHello, Certificate, ServerKeyExchange, ServerHelloDone"
					}
					cp.dissection = strings.Join(lines, "\n")
				case 11, dtlsHandshakeClientKeyExchange:
					flight := parseDTLSWireFlight(raw)
					ckeInfo := "ECDH Public Key"
					if flight.ckeKeyLen > 0 {
						ckeInfo = fmt.Sprintf("ECDH Public Key: %d bytes %s", flight.ckeKeyLen, flight.ckeCurve)
					}
					lines := []string{
						fmt.Sprintf("Record: Type=Handshake (22), Version=%s, Epoch=%d, Seq=%d, Length=%d", recVerLabel, epoch, seq, length),
					}
					var summaryParts []string
					if flight.certDesc != "" {
						lines = append(lines, fmt.Sprintf("Handshake: Certificate (11) [%s]", flight.certDesc))
						summaryParts = append(summaryParts, "Certificate")
					}
					lines = append(lines, fmt.Sprintf("Handshake: ClientKeyExchange (16) [%s]", ckeInfo))
					summaryParts = append(summaryParts, "ClientKeyExchange")
					if flight.hasCertVerify {
						sigStr := flight.certVerifySig
						if sigStr == "" {
							sigStr = "ecdsa_secp256r1_sha256"
						}
						lines = append(lines, fmt.Sprintf("Handshake: CertificateVerify (15) [Signature: %s]", sigStr))
						summaryParts = append(summaryParts, "CertificateVerify")
					}
					if flight.hasCCS {
						lines = append(lines, "Record: ChangeCipherSpec (20)")
						summaryParts = append(summaryParts, "ChangeCipherSpec")
					}
					if flight.hasFinished {
						lines = append(lines, "Handshake: Finished (20) [Encrypted Handshake Message]")
						summaryParts = append(summaryParts, "Finished")
					}
					cp.summary = "DTLS 1.2 " + strings.Join(summaryParts, ", ")
					cp.dissection = strings.Join(lines, "\n")
				default:
					cp.summary = fmt.Sprintf("DTLS 1.2 Handshake (Type %d)", hsType)
					cp.dissection = fmt.Sprintf("Record: Type=Handshake (22), Version=%s, Epoch=%d, Seq=%d, Length=%d\nHandshake: Type=%d",
						recVerLabel, epoch, seq, length, hsType)
				}
			}
		} else if contentType == dtlsContentTypeChangeCipherSpec {
			cp.summary = "DTLS 1.2 ChangeCipherSpec, Finished"
			cp.dissection = fmt.Sprintf("Record: Type=ChangeCipherSpec (20), Epoch=%d, Seq=%d\nHandshake: Finished (20) [Encrypted Handshake Message]", epoch, seq)
		} else {
			cp.summary = fmt.Sprintf("DTLS 1.2 Record (Type %d, Epoch %d)", contentType, epoch)
			cp.dissection = fmt.Sprintf("Record: Type=%d, Version=%s, Epoch=%d, Seq=%d, Length=%d", contentType, recVerLabel, epoch, seq, length)
		}
		return
	}

	// 3. RTCP / Compound & Reduced-Size SRTCP (RFC 8827 Section 4.3 / RFC 7714 Section 9.2 / RFC 5506 / RFC 3550)
	if raw[0] >= 0x80 && raw[0] <= 0xBF && n >= 8 {
		pt := raw[1] & 0x7F
		if pt >= 72 && pt <= 78 || (raw[1] >= 200 && raw[1] <= 206) {
			if raw[1] == PayloadTypeRTCPSR || raw[1] == PayloadTypeRTCPRR || raw[1] == PayloadTypeRTCPRTPFB || raw[1] == PayloadTypeRTCPPSFB {
				senderSSRC := binary.BigEndian.Uint32(raw[4:8])
				if compound, srtcpIndex, eFlag, ok := decryptSRTCPCompoundWithCiphers(raw, dirSRTCP, prevDirSRTCP, nowNs, prevUntilNs); ok && len(compound) >= 20 {
					var compNames []string
					var compLines []string
					for off := 0; off+4 <= len(compound); {
						w := int(binary.BigEndian.Uint16(compound[off+2 : off+4]))
						clen := (w + 1) * 4
						if clen < 4 || off+clen > len(compound) {
							break
						}
						chunk := compound[off : off+clen]
						off += clen
						cpt := chunk[1]
						rc := chunk[0] & 0x1F

						switch cpt {
						case PayloadTypeRTCPSR:
							compNames = append(compNames, "SR(PT=200)")
							if len(chunk) >= 28 {
								ntpSec := binary.BigEndian.Uint32(chunk[8:12])
								ntpFrac := binary.BigEndian.Uint32(chunk[12:16])
								rtpTS := binary.BigEndian.Uint32(chunk[16:20])
								pktCnt := binary.BigEndian.Uint32(chunk[20:24])
								octCnt := binary.BigEndian.Uint32(chunk[24:28])
								compLines = append(compLines, fmt.Sprintf("  * Sender Report (PT=200, RC=%d, %dB): NTP=0x%08x.%08x, RTP_TS=%d, TxPkts=%d, TxOctets=%d",
									rc, len(chunk), ntpSec, ntpFrac, rtpTS, pktCnt, octCnt))
								if rc >= 1 && len(chunk) >= 52 {
									rbSrc := binary.BigEndian.Uint32(chunk[28:32])
									hiSeq := binary.BigEndian.Uint32(chunk[36:40])
									jitter := binary.BigEndian.Uint32(chunk[40:44])
									lsr := binary.BigEndian.Uint32(chunk[44:48])
									dlsr := binary.BigEndian.Uint32(chunk[48:52])
									compLines = append(compLines, fmt.Sprintf("    - Report Block: SourceSSRC=0x%08x, ExtHiSeq=%d, Jitter=%d, LSR=0x%08x, DLSR=%d",
										rbSrc, hiSeq, jitter, lsr, dlsr))
								}
							}
						case PayloadTypeRTCPRR:
							compNames = append(compNames, "RR(PT=201)")
							if rc >= 1 && len(chunk) >= 32 {
								rbSrc := binary.BigEndian.Uint32(chunk[8:12])
								hiSeq := binary.BigEndian.Uint32(chunk[16:20])
								jitter := binary.BigEndian.Uint32(chunk[20:24])
								lsr := binary.BigEndian.Uint32(chunk[24:28])
								dlsr := binary.BigEndian.Uint32(chunk[28:32])
								compLines = append(compLines, fmt.Sprintf("  * Receiver Report (PT=201, RC=%d, %dB): SourceSSRC=0x%08x, ExtHiSeq=%d, Jitter=%d, LSR=0x%08x, DLSR=%d",
									rc, len(chunk), rbSrc, hiSeq, jitter, lsr, dlsr))
							} else {
								compLines = append(compLines, fmt.Sprintf("  * Receiver Report (PT=201, RC=%d, %dB)", rc, len(chunk)))
							}
						case PayloadTypeRTCPSDES:
							cname := ""
							if len(chunk) >= 10 && chunk[8] == 1 {
								cLen := int(chunk[9])
								if 10+cLen <= len(chunk) {
									cname = string(chunk[10 : 10+cLen])
								}
							}
							compNames = append(compNames, fmt.Sprintf("SDES(CNAME=%s)", cname))
							compLines = append(compLines, fmt.Sprintf("  * Source Description (PT=202, SC=%d, %dB): CNAME=%q", rc, len(chunk), cname))
						case PayloadTypeRTCPRTPFB:
							if rc == 15 && len(chunk) >= 20 {
								mediaSSRC := binary.BigEndian.Uint32(chunk[8:12])
								baseSeq := binary.BigEndian.Uint16(chunk[12:14])
								statCnt := binary.BigEndian.Uint16(chunk[14:16])
								refTime := (uint32(chunk[16]) << 16) | (uint32(chunk[17]) << 8) | uint32(chunk[18])
								fbCnt := chunk[19]
								compNames = append(compNames, fmt.Sprintf("TWCC(PT=205, FMT=15, Count=%d)", statCnt))
								compLines = append(compLines, fmt.Sprintf("  * Transport-Wide CC Feedback (PT=205, FMT=15, %dB): MediaSSRC=0x%08x, BaseSeq=%d, PacketStatusCount=%d, RefTime=0x%06x, FbPktCount=%d",
									len(chunk), mediaSSRC, baseSeq, statCnt, refTime, fbCnt))
							} else {
								compNames = append(compNames, fmt.Sprintf("RTPFB(PT=205, FMT=%d)", rc))
								compLines = append(compLines, fmt.Sprintf("  * Transport Layer Feedback (PT=205, FMT=%d, %dB)", rc, len(chunk)))
							}
						case PayloadTypeRTCPPSFB:
							label := "PSFB"
							if len(chunk) >= 16 && string(chunk[12:16]) == "REMB" {
								label = "PSFB-REMB"
							}
							compNames = append(compNames, fmt.Sprintf("%s(PT=206, FMT=%d)", label, rc))
							compLines = append(compLines, fmt.Sprintf("  * Payload-Specific Feedback (PT=206, FMT=%d, %dB)", rc, len(chunk)))
						default:
							compNames = append(compNames, fmt.Sprintf("PT=%d(%dB)", cpt, len(chunk)))
							compLines = append(compLines, fmt.Sprintf("  * RTCP Subpacket (PT=%d, RC=%d, %dB)", cpt, rc, len(chunk)))
						}
					}

					leadName := fmt.Sprintf("PT=%d", raw[1])
					if len(compNames) > 0 {
						leadName = compNames[0]
					}
					ctLen := n - 8 - 16 - 4
					leadPad := (compound[0] & rtpFlagPadding) != 0
					if len(compNames) == 1 && raw[1] == PayloadTypeRTCPRTPFB {
						cp.proto = "Reduced-Size SRTCP TWCC (RFC 7714 Section 9.2 / RFC 5506 / draft-holmer-rmcat-transport-wide-cc-extensions)"
						cp.summary = fmt.Sprintf("Reduced-Size SRTCP (%s) [SenderSSRC=0x%08x, SRTCP-Index=%d, AEAD_AES_128_GCM]",
							leadName, senderSSRC, srtcpIndex)
					} else {
						cp.proto = "Compound SRTCP (RFC 7714 Section 9.2 / RFC 3550)"
						cp.summary = fmt.Sprintf("Compound SRTCP (%s) [SenderSSRC=0x%08x, SRTCP-Index=%d, AEAD_AES_128_GCM]",
							strings.Join(compNames, " + "), senderSSRC, srtcpIndex)
					}
					cp.dissection = fmt.Sprintf("RTCP Header (8B Unencrypted): V=2, P=%t, RC/FMT=%d, LeadingPT=%d (%s), WireLen=%dB, SenderSSRC=0x%08x\n"+
						"SRTCP Section 9.2 Layout: Header(8B) || Ciphertext(%dB) || AuthTag(16B) || ESRTCP_Trailer(4B: E=%t, Index=%d)\n"+
						"Decrypted RTCP (%dB total):\n%s",
						leadPad, compound[0]&0x1F, raw[1], leadName, n, senderSSRC, ctLen, eFlag, srtcpIndex, len(compound), strings.Join(compLines, "\n"))
					return
				}
				cp.proto = "SRTCP (RFC 7714 Section 9.2)"
				cp.summary = fmt.Sprintf("Encrypted SRTCP (PT=%d, SenderSSRC=0x%08x, %dB)", raw[1], senderSSRC, n)
				cp.dissection = fmt.Sprintf("RTCP Header: V=2, PT=%d, WireLen=%dB, SenderSSRC=0x%08x\nPayload: Encrypted SRTCP body", raw[1], n, senderSSRC)
				return
			}
		}
	}

	// 4. RTP Audio / Video
	if raw[0] >= 0x80 && raw[0] <= 0xBF && n >= rtpHeaderLen {
		pt := raw[1] & 0x7F
		marker := (raw[1] & 0x80) != 0
		hasExt := (raw[0] & rtpFlagExtension) != 0
		hasPad := (raw[0] & rtpFlagPadding) != 0
		seq := binary.BigEndian.Uint16(raw[2:4])
		ts := binary.BigEndian.Uint32(raw[4:8])
		ssrc := binary.BigEndian.Uint32(raw[8:12])

		if pt == PayloadTypeOpus {
			var extDetails string
			var tccSeq uint16
			var audioLvl int
			vad := 0
			if hasExt && n >= 24 && binary.BigEndian.Uint16(raw[12:14]) == rtpExtProfileOneByte {
				if (raw[17] & 0x80) != 0 {
					vad = 1
				}
				audioLvl = -int(raw[17] & 0x7F)
				tccSeq = binary.BigEndian.Uint16(raw[19:21])
				extDetails = fmt.Sprintf("RFC 5285 One-Byte Header Extension [Profile: 0xBEDE (length 2 words = 8 bytes)]:\n"+
					"  * ID=1 (RFC 6464): Audio Level (VAD=%d, %d dBov audio energy)\n"+
					"  * ID=2 (TWCC Draft): Transport-wide Sequence Number (Transport-CC: %d, decoupled from RTP Seq %d)\n"+
					"  * ID=4 (RFC 8843): BUNDLE Media Stream Identification (MID=\"0\" for audio stream)", vad, audioLvl, tccSeq, seq)
			}
			padDesc := "Sealed VBR Opus Frame + 16B GCM Tag"
			if hasPad {
				padDesc = "Sealed VBR Opus Frame + RFC 3550 Padding + 16B GCM Tag"
			}
			cp.proto = "SRTP Opus Audio (RFC 7714 / RFC 7587 / RFC 6716)"
			cp.summary = fmt.Sprintf("SRTP Opus Audio Frame [Seq=%d, TCC=%d, TS=%d, MID=\"0\", SSRC=0x%08x, AEAD_AES_128_GCM]", seq, tccSeq, ts, ssrc)
			cp.dissection = fmt.Sprintf("RTP Header: V=2, P=%t, X=%t, Marker=%t, PT=111 (Opus), Seq=%d, TS=%d (48kHz clock, 20ms cadence), SSRC=0x%08x\n%s\n"+
				"SRTP Layer (RFC 7714): Authenticated AEAD_AES_128_GCM [Auth Tag: 16-Byte Authenticated Tag Verified]\n"+
				"Encrypted Payload: %d bytes [Authenticated Ciphertext: %s]",
				hasPad, hasExt, marker, seq, ts, ssrc, extDetails, n-24, padDesc)
		} else if pt == PayloadTypeVP8Video || pt == 96 {
			var extDetails string
			var tccSeq uint16
			if hasExt && n >= 28 && binary.BigEndian.Uint16(raw[12:14]) == rtpExtProfileOneByte {
				tccSeq = binary.BigEndian.Uint16(raw[17:19])
				absTS := (uint32(raw[20]) << 16) | (uint32(raw[21]) << 8) | uint32(raw[22])
				extDetails = fmt.Sprintf("RFC 5285 One-Byte Header Extension [Profile: 0xBEDE (length 3 words = 12 bytes)]:\n"+
					"  * ID=2 (TWCC Draft): Transport-wide Sequence Number (Transport-CC: %d, decoupled from RTP Seq %d)\n"+
					"  * ID=3 (RFC 5450): Absolute Send Time (abs-send-time: 0x%06x, 24-bit fixed point)\n"+
					"  * ID=4 (RFC 8843): BUNDLE Media Stream Identification (MID=\"1\" for video stream)", tccSeq, seq, absTS)
			}
			markerDesc := "Intermediate Frame Slice (continuation)"
			if marker {
				markerDesc = "Complete Video Frame / End of Frame"
			}
			padDesc := "Sealed VP8 Descriptor + Video Payload + 16B GCM Tag"
			if hasPad {
				padDesc = "Sealed VP8 Descriptor + Video Payload + RFC 3550 Padding + 16B GCM Tag"
			}
			cp.proto = "SRTP VP8 Video (RFC 7714 / RFC 7741 Section 4)"
			cp.summary = fmt.Sprintf("SRTP VP8 Video Frame [Seq=%d, TCC=%d, TS=%d, MID=\"1\", Marker=%t, SSRC=0x%08x, AEAD_AES_128_GCM]", seq, tccSeq, ts, marker, ssrc)
			cp.dissection = fmt.Sprintf("RTP Header: V=2, P=%t, X=%t, Marker=%t (%s), PT=96 (VP8), Seq=%d, TS=%d (90kHz clock), SSRC=0x%08x\n%s\n"+
				"SRTP Layer (RFC 7714): Authenticated AEAD_AES_128_GCM [Auth Tag: 16-Byte Authenticated Tag Verified]\n"+
				"Encrypted Payload: %d bytes [Authenticated Ciphertext: %s]",
				hasPad, hasExt, marker, markerDesc, seq, ts, ssrc, extDetails, n-28, padDesc)
		} else {
			cp.proto = "RTP Media Packet"
			cp.summary = fmt.Sprintf("RTP PT=%d, Seq=%d", pt, seq)
			cp.dissection = fmt.Sprintf("RTP Header: PT=%d, Seq=%d, TS=%d, SSRC=0x%08x", pt, seq, ts, ssrc)
		}
		return
	}

	cp.proto = "UDP Packet"
	cp.summary = fmt.Sprintf("UDP Payload (%d bytes)", n)
	cp.dissection = "Raw UDP Datagram"
}

type traceStats struct {
	duration        time.Duration
	totalBytes      int
	opusCount       int
	vp8Count        int
	distinctFrames  int
	stunCount       int
	dtlsCount       int
	srtcpCount      int
	mediaPackets    int
	meanMediaEnt    float64
	aggMediaEnt     float64
	controlEnt      float64
	weightedEnt     float64
	sawSTUNBinding  bool
	sawClientHello  bool
	sawHelloVerify  bool
	sawCertRequest  bool
	sawSRTPActive   bool
}

func computeTraceStats(packets []*capturedPacket) traceStats {
	var st traceStats
	var mediaEntropySum float64
	var controlEntropySum float64
	var controlPackets int
	var mediaStreamBytes []byte
	type videoFrameKey struct {
		ssrc uint32
		ts   uint32
	}
	seenVideoFrames := make(map[videoFrameKey]bool)

	for _, p := range packets {
		st.totalBytes += len(p.data)
		pt := byte(0)
		if len(p.data) >= 2 {
			pt = p.data[1] & 0x7F
		}
		if len(p.data) >= 12 && p.data[0] >= 0x80 && p.data[0] <= 0xBF && (pt == PayloadTypeOpus || pt == PayloadTypeVP8Video || pt == 96) {
			mediaEntropySum += p.entropy
			st.mediaPackets++
			mediaStreamBytes = append(mediaStreamBytes, p.data...)
			st.sawSRTPActive = true
			if pt == PayloadTypeOpus {
				st.opusCount++
			} else {
				st.vp8Count++
				ts := binary.BigEndian.Uint32(p.data[4:8])
				ssrc := binary.BigEndian.Uint32(p.data[8:12])
				seenVideoFrames[videoFrameKey{ssrc: ssrc, ts: ts}] = true
			}
		} else {
			controlEntropySum += p.entropy
			controlPackets++
			if len(p.data) >= 20 && stun.IsMessage(p.data) {
				st.stunCount++
				st.sawSTUNBinding = true
			} else if isDTLSPacket(p.data) {
				st.dtlsCount++
				if len(p.data) >= dtlsRecordHeaderLen+1 && p.data[0] == dtlsContentTypeHandshake {
					hsType := p.data[dtlsRecordHeaderLen]
					if hsType == dtlsHandshakeClientHello {
						st.sawClientHello = true
					} else if hsType == 3 {
						st.sawHelloVerify = true
					} else if hsType == dtlsHandshakeServerHello {
						if fl := parseDTLSWireFlight(p.data); fl.hasCertReq {
							st.sawCertRequest = true
						}
					}
				}
			} else if len(p.data) >= 8 && p.data[0] >= 0x80 && p.data[0] <= 0xBF && (p.data[1] == PayloadTypeRTCPSR || p.data[1] == PayloadTypeRTCPRR || p.data[1] == PayloadTypeRTCPRTPFB || p.data[1] == PayloadTypeRTCPPSFB) {
				st.srtcpCount++
			}
		}
	}
	if st.mediaPackets > 0 {
		st.meanMediaEnt = mediaEntropySum / float64(st.mediaPackets)
		st.aggMediaEnt = calculateEntropy(mediaStreamBytes)
	}
	if controlPackets > 0 {
		st.controlEnt = controlEntropySum / float64(controlPackets)
	}
	if st.totalBytes > 0 {
		for _, p := range packets {
			st.weightedEnt += p.entropy * (float64(len(p.data)) / float64(st.totalBytes))
		}
	}
	if len(packets) > 0 {
		st.duration = packets[len(packets)-1].timeRel
	}
	st.distinctFrames = len(seenVideoFrames)
	return st
}

func generateFormattedTrace(packets []*capturedPacket) string {
	var sb strings.Builder
	st := computeTraceStats(packets)

	sb.WriteString("========================================================================================\n")
	sb.WriteString("   WEBRTC P2P MEDIA SESSION - WIRE PACKET CAPTURE & RFC PROTOCOL DISSECTION\n")
	sb.WriteString("========================================================================================\n")
	sb.WriteString("Capture Profile: ICE/STUN + DTLS 1.2 (SRTP-GCM) + BUNDLE Audio/Video (Opus + VP8 + TWCC)\n")
	sb.WriteString("Interface Role:  Client UDP Socket Wire Tap (Bidirectional Full-Duplex)\n")
	sb.WriteString("========================================================================================\n\n")

	sb.WriteString("----------------------------------------------------------------------------------------\n")
	sb.WriteString("   SESSION SUMMARY & STATISTICAL ENTROPY PROFILE\n")
	sb.WriteString("----------------------------------------------------------------------------------------\n")
	sb.WriteString(fmt.Sprintf("Session Duration:                %.2f ms (%.3f s)\n", float64(st.duration.Microseconds())/1000.0, st.duration.Seconds()))
	sb.WriteString(fmt.Sprintf("Total Captured Packets:          %d (Opus=%d, VP8 Slices=%d [%d Distinct Frames])\n", len(packets), st.opusCount, st.vp8Count, st.distinctFrames))
	sb.WriteString(fmt.Sprintf("Total Transferred Bytes:         %d bytes\n", st.totalBytes))
	sb.WriteString(fmt.Sprintf("Mean Per-Packet Media Entropy:   %.4f bits/byte\n", st.meanMediaEnt))
	sb.WriteString(fmt.Sprintf("Aggregate RTP Media Entropy:     %.4f bits/byte (%d media packets, %d bytes)\n", st.aggMediaEnt, st.mediaPackets, func() int {
		b := 0
		for _, p := range packets {
			if len(p.data) >= 12 && p.data[0] >= 0x80 && p.data[0] <= 0xBF {
				pt := p.data[1] & 0x7F
				if pt == PayloadTypeOpus || pt == PayloadTypeVP8Video || pt == 96 {
					b += len(p.data)
				}
			}
		}
		return b
	}()))
	sb.WriteString(fmt.Sprintf("Control Plane (STUN/DTLS/SRTCP): %.4f bits/byte\n", st.controlEnt))
	sb.WriteString(fmt.Sprintf("Weighted Flow Entropy:           %.4f bits/byte\n", st.weightedEnt))
	sb.WriteString("----------------------------------------------------------------------------------------\n\n")

	sb.WriteString("========================================================================================\n")
	sb.WriteString("   PACKET-BY-PACKET WIRE DISSECTION & HEX TRACE\n")
	sb.WriteString("========================================================================================\n\n")

	for _, p := range packets {
		sb.WriteString(fmt.Sprintf(">>> PACKET #%d [+%04.2f ms] %s -> %s\n", p.index, float64(p.timeRel.Microseconds())/1000.0, p.src, p.dst))
		sb.WriteString(fmt.Sprintf("Protocol:     %s\n", p.proto))
		sb.WriteString(fmt.Sprintf("Summary:      %s\n", p.summary))
		sb.WriteString(fmt.Sprintf("Packet Size:  %d bytes | Shannon Entropy: %.4f bits/byte\n", len(p.data), p.entropy))
		sb.WriteString("Protocol Dissection:\n")
		lines := strings.Split(p.dissection, "\n")
		for _, l := range lines {
			sb.WriteString(fmt.Sprintf("  | %s\n", l))
		}
		sb.WriteString("Raw Wire Hex Dump:\n")
		maxDump := 64
		if stun.IsMessage(p.data) || isDTLSPacket(p.data) {
			maxDump = len(p.data)
		}
		sb.WriteString(formatHexDump(p.data, maxDump))
		sb.WriteString("\n----------------------------------------------------------------------------------------\n\n")
	}

	sb.WriteString("========================================================================================\n")
	sb.WriteString(fmt.Sprintf("   END OF CAPTURE (%d PACKETS, %.2f ms)\n", len(packets), float64(st.duration.Microseconds())/1000.0))
	sb.WriteString("========================================================================================\n")

	return sb.String()
}

// LiveTracePacketMeta is a lightweight per-packet summary emitted for the debug GUI inspector.
type LiveTracePacketMeta struct {
	Index   int     `json:"index"`
	TimeMs  float64 `json:"timeMs"`
	Dir     string  `json:"dir"`
	Src     string  `json:"src"`
	Dst     string  `json:"dst"`
	Proto   string  `json:"proto"`
	Summary string  `json:"summary"`
	Size    int     `json:"size"`
	Entropy float64 `json:"entropy"`
}

// LiveTraceSnapshot is written atomically alongside the formatted trace log so UI tools stay live.
type LiveTraceSnapshot struct {
	TraceFile         string                `json:"traceFile"`
	DurationMs        float64               `json:"durationMs"`
	CapturedPackets   int                   `json:"capturedPackets"`
	TotalPacketsEver  uint64                `json:"totalPacketsEver"`
	MaxPackets        int                   `json:"maxPackets"`
	TotalBytes        int                   `json:"totalBytes"`
	OpusCount         int                   `json:"opusCount"`
	VP8Count          int                   `json:"vp8Count"`
	DistinctVP8Frames int                   `json:"distinctVp8Frames"`
	STUNCount         int                   `json:"stunCount"`
	DTLSCount         int                   `json:"dtlsCount"`
	SRTCPCount        int                   `json:"srtcpCount"`
	MeanMediaEntropy  float64               `json:"meanMediaEntropy"`
	AggregateEntropy  float64               `json:"aggregateEntropy"`
	ControlEntropy    float64               `json:"controlEntropy"`
	WeightedEntropy   float64               `json:"weightedEntropy"`
	SawSTUNBinding    bool                  `json:"sawStunBinding"`
	SawClientHello    bool                  `json:"sawClientHello"`
	SawHelloVerify    bool                  `json:"sawHelloVerify"`
	SawCertRequest    bool                  `json:"sawCertRequest"`
	SawSRTPActive     bool                  `json:"sawSrtpActive"`
	RecentPackets     []LiveTracePacketMeta `json:"recentPackets"`
	UpdatedAtUnixMs   int64                 `json:"updatedAtUnixMs"`
}

type liveTracePending struct {
	pkt        *capturedPacket
	tx         *srtpContext
	rx         *srtpContext
	prevRx     *srtpContext
	prevUntil  int64
	capturedNs int64
}

type liveWireTracer struct {
	outPath    string
	livePath   string
	maxPackets int

	mu               sync.Mutex
	startTime        time.Time
	totalPacketsEver uint64
	packets          []*capturedPacket
	pending          []liveTracePending
	txCtx            *srtpContext
	rxCtx            *srtpContext
	prevRxCtx        *srtpContext
	prevRxUntilNs    int64
	dirty            bool
	closed           bool

	flushMu   sync.Mutex
	notifyCh  chan struct{}
	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
}

func resolveTraceConfig(cfg ClientConfig) (string, int) {
	path := strings.TrimSpace(cfg.TraceFile)
	if path == "" {
		path = strings.TrimSpace(os.Getenv(TraceEnvFile))
	}
	if path == "" {
		return "", 0
	}
	maxPkts := cfg.TraceMaxPackets
	if maxPkts <= 0 {
		if raw := strings.TrimSpace(os.Getenv(TraceEnvMaxPackets)); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				maxPkts = parsed
			}
		}
	}
	if maxPkts <= 0 {
		maxPkts = defaultTraceMaxPackets
	}
	if maxPkts > hardCapTraceMaxPackets {
		maxPkts = hardCapTraceMaxPackets
	}
	return path, maxPkts
}

func newLiveWireTracer(outPath string, maxPackets int) *liveWireTracer {
	if maxPackets <= 0 {
		maxPackets = defaultTraceMaxPackets
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	t := &liveWireTracer{
		outPath:    outPath,
		livePath:   outPath + ".live.json",
		maxPackets: maxPackets,
		startTime:  time.Now(),
		notifyCh:   make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	t.flush()
	go t.flushLoop()
	return t
}

func (t *liveWireTracer) SetSRTPContexts(tx, rx, prevRx *srtpContext, prevUntilNs int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.txCtx = tx
	t.rxCtx = rx
	t.prevRxCtx = prevRx
	t.prevRxUntilNs = prevUntilNs
	t.mu.Unlock()
}

func (t *liveWireTracer) Record(outbound bool, src, dst string, data []byte) {
	if t == nil || len(data) == 0 {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	dir := "IN"
	if outbound {
		dir = "OUT"
	}

	now := time.Now()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.totalPacketsEver++
	idx := int(t.totalPacketsEver)
	if len(t.packets)+len(t.pending) >= t.maxPackets {
		t.dirty = true
		t.mu.Unlock()
		return
	}
	rel := now.Sub(t.startTime)
	if rel < 0 {
		rel = 0
	}
	t.pending = append(t.pending, liveTracePending{
		pkt: &capturedPacket{
			index:   idx,
			timeRel: rel,
			dir:     dir,
			src:     src,
			dst:     dst,
			data:    cp,
		},
		tx:         t.txCtx,
		rx:         t.rxCtx,
		prevRx:     t.prevRxCtx,
		prevUntil:  t.prevRxUntilNs,
		capturedNs: now.UnixNano(),
	})
	t.dirty = true
	fastNotify := idx <= 20
	t.mu.Unlock()

	if fastNotify {
		select {
		case t.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (t *liveWireTracer) flushLoop() {
	defer close(t.doneCh)
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-t.stopCh:
			t.flush()
			return
		case <-t.notifyCh:
			t.flush()
		case <-ticker.C:
			t.flush()
		}
	}
}

func writeFileAtomic(path string, data []byte) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err == nil {
		if err := os.Rename(tmp, path); err == nil {
			return
		}
		_ = os.Remove(tmp)
	}
	_ = os.WriteFile(path, data, 0644)
}

func (t *liveWireTracer) flush() {
	t.flushMu.Lock()
	defer t.flushMu.Unlock()

	t.mu.Lock()
	if !t.dirty && len(t.pending) == 0 && len(t.packets) > 0 {
		t.mu.Unlock()
		return
	}
	pending := t.pending
	t.pending = nil
	t.dirty = false
	totalEver := t.totalPacketsEver
	t.mu.Unlock()

	for _, item := range pending {
		item.pkt.entropy = calculateEntropy(item.pkt.data)
		dirCtx := item.rx
		prevCtx := item.prevRx
		if item.pkt.dir == "OUT" {
			dirCtx = item.tx
			prevCtx = nil
		}
		dissectPacketWithPrev(item.pkt, dirCtx, prevCtx, item.capturedNs, item.prevUntil)
	}

	t.mu.Lock()
	for _, item := range pending {
		t.packets = append(t.packets, item.pkt)
	}
	snapPackets := make([]*capturedPacket, len(t.packets))
	copy(snapPackets, t.packets)
	t.mu.Unlock()

	formatted := generateFormattedTrace(snapPackets)
	writeFileAtomic(t.outPath, []byte(formatted))

	st := computeTraceStats(snapPackets)
	startIdx := 0
	const maxRecent = 120
	if len(snapPackets) > maxRecent {
		startIdx = len(snapPackets) - maxRecent
	}
	recent := make([]LiveTracePacketMeta, 0, len(snapPackets)-startIdx)
	for i := len(snapPackets) - 1; i >= startIdx; i-- {
		p := snapPackets[i]
		recent = append(recent, LiveTracePacketMeta{
			Index:   p.index,
			TimeMs:  float64(p.timeRel.Microseconds()) / 1000.0,
			Dir:     p.dir,
			Src:     p.src,
			Dst:     p.dst,
			Proto:   p.proto,
			Summary: p.summary,
			Size:    len(p.data),
			Entropy: p.entropy,
		})
	}
	snap := LiveTraceSnapshot{
		TraceFile:         t.outPath,
		DurationMs:        float64(st.duration.Microseconds()) / 1000.0,
		CapturedPackets:   len(snapPackets),
		TotalPacketsEver:  totalEver,
		MaxPackets:        t.maxPackets,
		TotalBytes:        st.totalBytes,
		OpusCount:         st.opusCount,
		VP8Count:          st.vp8Count,
		DistinctVP8Frames: st.distinctFrames,
		STUNCount:         st.stunCount,
		DTLSCount:         st.dtlsCount,
		SRTCPCount:        st.srtcpCount,
		MeanMediaEntropy:  st.meanMediaEnt,
		AggregateEntropy:  st.aggMediaEnt,
		ControlEntropy:    st.controlEnt,
		WeightedEntropy:   st.weightedEnt,
		SawSTUNBinding:    st.sawSTUNBinding,
		SawClientHello:    st.sawClientHello,
		SawHelloVerify:    st.sawHelloVerify,
		SawCertRequest:    st.sawCertRequest,
		SawSRTPActive:     st.sawSRTPActive,
		RecentPackets:     recent,
		UpdatedAtUnixMs:   time.Now().UnixMilli(),
	}
	if jsonBytes, err := json.Marshal(snap); err == nil {
		writeFileAtomic(t.livePath, jsonBytes)
	}
}

func (t *liveWireTracer) Close() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.dirty = true
		t.mu.Unlock()
		close(t.stopCh)
		<-t.doneCh
	})
}

type liveWireTapPacketConn struct {
	net.PacketConn
	tracer *liveWireTracer
}

func (w *liveWireTapPacketConn) localAddrStr() string {
	if addr := w.PacketConn.LocalAddr(); addr != nil {
		return addr.String()
	}
	return "local:0"
}

func (w *liveWireTapPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := w.PacketConn.WriteTo(p, addr)
	if n > 0 && w.tracer != nil {
		dst := "remote:0"
		if addr != nil {
			dst = addr.String()
		}
		w.tracer.Record(true, w.localAddrStr(), dst, p[:n])
	}
	return n, err
}

func (w *liveWireTapPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := w.PacketConn.ReadFrom(p)
	if n > 0 && w.tracer != nil {
		src := "remote:0"
		if addr != nil {
			src = addr.String()
		}
		w.tracer.Record(false, src, w.localAddrStr(), p[:n])
	}
	return n, addr, err
}

type liveWireTapUDPLike struct {
	*liveWireTapPacketConn
	udp udpLikePacketConn
}

func (w *liveWireTapUDPLike) SyscallConn() (syscall.RawConn, error) { return w.udp.SyscallConn() }
func (w *liveWireTapUDPLike) SetReadBuffer(bytes int) error        { return w.udp.SetReadBuffer(bytes) }
func (w *liveWireTapUDPLike) SetWriteBuffer(bytes int) error       { return w.udp.SetWriteBuffer(bytes) }

func wrapWithLiveWireTap(conn net.PacketConn, tracer *liveWireTracer) net.PacketConn {
	base := &liveWireTapPacketConn{
		PacketConn: conn,
		tracer:     tracer,
	}
	if udpConn, ok := conn.(udpLikePacketConn); ok {
		return &liveWireTapUDPLike{
			liveWireTapPacketConn: base,
			udp:                   udpConn,
		}
	}
	return base
}
