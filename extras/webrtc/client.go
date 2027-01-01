package webrtc

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/dtls/v3/pkg/crypto/signaturehash"
	"github.com/pion/dtls/v3/pkg/protocol/extension"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/stun/v3"
)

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

	backupMu             sync.Mutex
	backupMinPort        uint16
	backupMaxPort        uint16
	backupBucket         time.Duration
	backupStep           int64
	backupActiveAddr     net.Addr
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
	activeDTLS    *dtls.Conn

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
				c.sched.activeCoverLevel(&c.media, nowNs)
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

		// 3. True WebRTC Packet (0x80..0xBF) вЂ” strictly fail closed until DTLS-SRTP keys exist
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
				c.sched.recordRXBytes(&c.media, payloadLen, nowNs)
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
