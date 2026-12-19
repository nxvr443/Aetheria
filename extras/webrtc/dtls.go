package webrtc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
)

var _ = dtls.VersionDTLS12

const (
	dtlsContentTypeChangeCipherSpec = 20 // 0x14
	dtlsContentTypeAlert            = 21 // 0x15
	dtlsContentTypeHandshake        = 22 // 0x16

	dtlsVersion12Major = 0xfe
	dtlsVersion12Minor = 0xfd // DTLS 1.2 = {0xfe, 0xfd}
	dtlsVersion10Minor = 0xff // DTLS 1.0 wire record header on ClientHello = {0xfe, 0xff}

	dtlsHandshakeClientHello       = 1
	dtlsHandshakeServerHello       = 2
	dtlsHandshakeCertificate       = 11
	dtlsHandshakeServerKeyExchange = 12
	dtlsHandshakeServerHelloDone   = 14
	dtlsHandshakeClientKeyExchange = 16
	dtlsHandshakeFinished          = 20

	dtlsRecordHeaderLen    = 13
	dtlsHandshakeHeaderLen = 12
)

// getWebRTCCertificateDER generates a fresh ephemeral self-signed ECDSA P-256 certificate in DER
// format with a randomized 128-bit serial number, Chrome-style "WebRTC" CommonName, 30-day
// validity window, and DigitalSignature key usage, along with its private key.
func getWebRTCCertificateDER() ([]byte, *ecdsa.PrivateKey) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil
	}

	var rnd [24]byte
	_, _ = rand.Read(rnd[:])

	var serialBytes [16]byte
	copy(serialBytes[:], rnd[:16])
	serialBytes[0] &= 0x7F // Positive RFC 5280 ASN.1 INTEGER
	serial := new(big.Int).SetBytes(serialBytes[:])
	if serial.Cmp(big.NewInt(1)) <= 0 {
		serial = big.NewInt(2)
	}

	now := time.Now()
	notBefore := now.Add(-time.Duration(1+int(rnd[16]%24)) * time.Hour)
	notAfter := notBefore.Add(30 * 24 * time.Hour)

	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "WebRTC",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil
	}
	return der, priv
}

// getServerPionTLSCertificate generates a fresh, ephemeral self-signed ECDSA certificate per DTLS handshake,
// matching authentic WebRTC implementations and preventing cross-connection certificate fingerprint oracles.
func getServerPionTLSCertificate() tls.Certificate {
	der, priv := getWebRTCCertificateDER()
	if len(der) == 0 || priv == nil {
		return tls.Certificate{}
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

// getPionTLSCertificate returns a fresh ephemeral certificate for DTLS handshakes.
func getPionTLSCertificate() tls.Certificate {
	return getServerPionTLSCertificate()
}

// getClientPionTLSCertificate creates an authentic, fresh ephemeral certificate per PeerConnection matching Chromium libwebrtc.
func getClientPionTLSCertificate() tls.Certificate {
	der, priv := getWebRTCCertificateDER()
	if len(der) == 0 || priv == nil {
		return tls.Certificate{}
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

// dtlsDemuxConn provides a virtual net.PacketConn for Pion DTLS per remote peer.
type dtlsDemuxConn struct {
	parent    net.PacketConn
	rAddr     net.Addr
	inCh      chan []byte
	closed    chan struct{}
	closeOnce sync.Once

	dlMu     sync.Mutex
	deadline time.Time
	dlNotify chan struct{}
}

func newDTLSDemuxConn(parent net.PacketConn, rAddr net.Addr) *dtlsDemuxConn {
	return &dtlsDemuxConn{
		parent:   parent,
		rAddr:    rAddr,
		inCh:     make(chan []byte, 64),
		closed:   make(chan struct{}),
		dlNotify: make(chan struct{}),
	}
}

func (d *dtlsDemuxConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-d.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		select {
		case pkt, ok := <-d.inCh:
			if !ok {
				return 0, nil, net.ErrClosed
			}
			if len(p) < len(pkt) {
				return 0, nil, io.ErrShortBuffer
			}
			n := copy(p, pkt)
			return n, d.rAddr, nil
		default:
		}

		d.dlMu.Lock()
		dl := d.deadline
		notifyCh := d.dlNotify
		d.dlMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			dur := time.Until(dl)
			if dur <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(dur)
			timerCh = timer.C
		}

		select {
		case <-d.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-notifyCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case pkt, ok := <-d.inCh:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				return 0, nil, net.ErrClosed
			}
			if len(p) < len(pkt) {
				return 0, nil, io.ErrShortBuffer
			}
			n := copy(p, pkt)
			return n, d.rAddr, nil
		}
	}
}

func (d *dtlsDemuxConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	target := addr
	if target == nil {
		target = d.rAddr
	}
	return d.parent.WriteTo(p, target)
}

func (d *dtlsDemuxConn) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
	})
	return nil
}

func (d *dtlsDemuxConn) LocalAddr() net.Addr { return d.parent.LocalAddr() }
func (d *dtlsDemuxConn) SetDeadline(t time.Time) error {
	rErr := d.SetReadDeadline(t)
	wErr := d.SetWriteDeadline(t)
	if rErr != nil {
		return rErr
	}
	return wErr
}
func (d *dtlsDemuxConn) SetReadDeadline(t time.Time) error {
	d.dlMu.Lock()
	d.deadline = t
	close(d.dlNotify)
	d.dlNotify = make(chan struct{})
	d.dlMu.Unlock()
	return nil
}
func (d *dtlsDemuxConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// isDTLSPacket returns true if the packet conforms to RFC 7983 DTLS boundaries (20..63)
// with a DTLS 1.2 ({0xfe, 0xfd}) or ClientHello DTLS 1.0 ({0xfe, 0xff}) record version.
func isDTLSPacket(b []byte) bool {
	if len(b) < dtlsRecordHeaderLen {
		return false
	}
	firstByte := b[0]
	return firstByte >= 20 && firstByte <= 63 && b[1] == dtlsVersion12Major && (b[2] == dtlsVersion12Minor || b[2] == dtlsVersion10Minor)
}

