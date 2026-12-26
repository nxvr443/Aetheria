package webrtc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	// DefaultSilentBlackholeThreshold is how long an actively sending client
	// can go without any authenticated inbound packet (STUN/SRTCP/SRTP)
	// before assuming the current 5-tuple or port is silently dropped.
	DefaultSilentBlackholeThreshold = 4 * time.Second

	// DefaultBlackholeHopCooldown prevents rapid port thrashing during outages.
	DefaultBlackholeHopCooldown = 8 * time.Second

	// DefaultTOTPPortBucket is the time bucket duration for deterministic
	// port derivation shared between client and server without signaling.
	DefaultTOTPPortBucket = 2 * time.Minute
)

// DeriveTOTPPort deterministically maps (stunSecret, bucket) into [minPort, maxPort]
// using HMAC-SHA256. Both client and server can compute the same backup port
// without sending any extra metadata over the wire.
func DeriveTOTPPort(stunSecret string, bucket int64, minPort, maxPort uint16) uint16 {
	if minPort == 0 || maxPort < minPort {
		return 0
	}
	span := uint64(maxPort) - uint64(minPort) + 1
	mac := hmac.New(sha256.New, []byte(stunSecret))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(bucket))
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	val := binary.BigEndian.Uint64(sum[:8])
	return minPort + uint16(val%span)
}

// isSilentBlackhole reports whether an established WebRTC tunnel appears to be
// silently dropped (outbound traffic sent recently, no authenticated inbound
// packet within threshold, and cooldown elapsed since last recovery hop).
func isSilentBlackhole(nowNs, lastSendNs, lastInboundNs, lastRecoveryNs int64, threshold, cooldown time.Duration) bool {
	if lastSendNs <= 0 || lastInboundNs <= 0 {
		return false
	}
	if lastSendNs < lastInboundNs {
		return false
	}
	if nowNs-lastSendNs > int64(threshold) {
		return false
	}
	if nowNs-lastInboundNs < int64(threshold) {
		return false
	}
	if lastRecoveryNs > 0 && nowNs-lastRecoveryNs < int64(cooldown) {
		return false
	}
	return true
}

func resolveUDPAddr(addr net.Addr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		return ua
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return net.UDPAddrFromAddrPort(ap)
	}
	return nil
}

// SetBackupPortRange enables deterministic TOTP backup port hopping on silent
// blackhole detection. Pass minPort=0 to disable.
func (c *ClientPacketConn) SetBackupPortRange(minPort, maxPort uint16, bucketDuration time.Duration) {
	if bucketDuration <= 0 {
		bucketDuration = DefaultTOTPPortBucket
	}
	c.backupMu.Lock()
	c.backupMinPort = minPort
	c.backupMaxPort = maxPort
	c.backupBucket = bucketDuration
	c.backupMu.Unlock()
}

func (c *ClientPacketConn) noteValidInbound(nowNs int64) {
	atomic.StoreInt64(&c.lastInboundNano, nowNs)
}

// applyBackupAddr returns the active hopped destination address if a blackhole
// recovery hop has occurred; otherwise returns addr unchanged.
func (c *ClientPacketConn) applyBackupAddr(addr net.Addr) net.Addr {
	c.backupMu.Lock()
	active := c.backupActiveAddr
	c.backupMu.Unlock()
	if active != nil {
		return active
	}
	return addr
}

// maybeRecoverFromBlackhole checks for a silent drop and, if detected and a
// backup port range is configured, rotates media state, pins backupActiveAddr
// so ALL subsequent outbound packets use the new port, and migrates via STUN.
func (c *ClientPacketConn) maybeRecoverFromBlackhole(currentAddr net.Addr) net.Addr {
	effective := c.applyBackupAddr(currentAddr)
	if atomic.LoadUint32(&c.dtlsReady) != 1 || c.srtp.Load() == nil || effective == nil {
		return effective
	}
	now := c.now()
	nowNs := now.UnixNano()
	lastSendNs := atomic.LoadInt64(&c.lastWriteNano)
	lastInNs := atomic.LoadInt64(&c.lastInboundNano)
	lastRecNs := atomic.LoadInt64(&c.lastBlackholeHopNano)
	if !isSilentBlackhole(nowNs, lastSendNs, lastInNs, lastRecNs, DefaultSilentBlackholeThreshold, DefaultBlackholeHopCooldown) {
		return effective
	}

	c.backupMu.Lock()
	minP, maxP, bucketDur := c.backupMinPort, c.backupMaxPort, c.backupBucket
	step := c.backupStep
	c.backupMu.Unlock()
	if minP == 0 || maxP < minP {
		return effective
	}
	if !atomic.CompareAndSwapInt64(&c.lastBlackholeHopNano, lastRecNs, nowNs) {
		return effective
	}

	udpAddr := resolveUDPAddr(effective)
	if udpAddr == nil {
		return effective
	}
	if bucketDur <= 0 {
		bucketDur = DefaultTOTPPortBucket
	}
	bucket := now.Unix()/int64(bucketDur/time.Second) + step
	nextPort := DeriveTOTPPort(c.stunSecret, bucket, minP, maxP)
	if nextPort == 0 {
		return effective
	}
	if int(nextPort) == udpAddr.Port {
		bucket++
		nextPort = DeriveTOTPPort(c.stunSecret, bucket, minP, maxP)
	}

	nextAddr := &net.UDPAddr{
		IP:   append(net.IP(nil), udpAddr.IP...),
		Port: int(nextPort),
		Zone: udpAddr.Zone,
	}

	c.backupMu.Lock()
	c.backupStep++
	c.backupActiveAddr = nextAddr
	c.backupMu.Unlock()

	c.RotateSession()
	c.remoteAddrMu.Lock()
	c.remoteAddr = nextAddr
	c.remoteAddrMu.Unlock()
	c.dtlsRemote.Store(nextAddr.String())

	c.sessionMu.Lock()
	iceUser := c.iceUsername
	prevUser := c.prevICEUsername
	icePri := c.icePriority
	iceCtrl := c.iceControlling
	c.sessionMu.Unlock()

	if prevUser != "" && prevUser != iceUser {
		if req, err := buildSTUNBindingRequestWithICE(prevUser, c.stunSecret, icePri, iceCtrl); err == nil {
			_, _ = c.Conn.WriteTo(req, nextAddr)
		}
	}
	if req, err := buildSTUNBindingRequestWithICE(iceUser, c.stunSecret, icePri, iceCtrl); err == nil {
		_, _ = c.Conn.WriteTo(req, nextAddr)
	}
	return nextAddr
}
