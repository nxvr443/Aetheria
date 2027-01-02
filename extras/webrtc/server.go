package webrtc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/stun/v3"
)

type clientSession struct {
	iceUser       atomic.Pointer[string]
	mode          uint32 // stores clientProtocolMode atomically
	state         uint32 // stores clientSessionState atomically
	keySwapMu     sync.RWMutex
	srtp          atomic.Pointer[srtpPair]
	media         rtpMediaState
	sched         mediaSchedule
	remoteAddr    atomic.Value // stores remoteAddrBox
	lastSeenNano  int64
	lastRTPNano   int64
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
			var bufPtrsArr [maxRTPFragCount]*[]byte
			var pktsArr [maxRTPFragCount][]byte
			bufPtrs := bufPtrsArr[:0]
			pkts := pktsArr[:0]
			lastMarker := false
			for i, chunk := range chunks {
				sliceSameTS := i > 0
				fragMeta := [2]byte{fragID, (uint8(i) << 4) | total}
				bufPtr := rtpBufferPool.Get().(*[]byte)
				buf := *bufPtr
				wrappedLen := wrapMediaPacketWithMeta(buf, chunk, media, now, false, sliceSameTS, nil, false, &fragMeta, tx)
				if wrappedLen <= 0 {
					rtpBufferPool.Put(bufPtr)
					for _, bp := range bufPtrs {
						rtpBufferPool.Put(bp)
					}
					return false, false, errSRTPNotReady
				}
				lastMarker = wrappedLen > 1 && (buf[1]&0x80) != 0
				bufPtrs = append(bufPtrs, bufPtr)
				pkts = append(pkts, buf[:wrappedLen])
			}
			err := writePacketBatch(conn, pkts, addr)
			for _, bp := range bufPtrs {
				rtpBufferPool.Put(bp)
			}
			if err == nil && sched != nil {
				atomic.StoreInt64(&sched.lastVideoTxNano, now.UnixNano())
			}
			return true, lastMarker, err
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
					sess.sched.activeCoverLevel(&sess.media, nowNano)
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
				sess.sched.recordRXBytes(&sess.media, payloadLen, nowNs)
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
