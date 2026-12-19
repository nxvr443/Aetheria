package webrtc

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recordingPacketConn struct {
	net.PacketConn
	onWrite func([]byte, net.Addr)
}

func (r *recordingPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if r.onWrite != nil {
		r.onWrite(p, addr)
	}
	return r.PacketConn.WriteTo(p, addr)
}

// virtualClock provides a deterministic synchronized clock shared by protocol encoders and wire trace capture.
type virtualClock struct {
	mu  sync.Mutex
	cur time.Time
}

func newVirtualClock(start time.Time) *virtualClock {
	return &virtualClock{cur: start}
}

func (c *virtualClock) Now() time.Time {
	c.mu.Lock()
	t := c.cur
	c.mu.Unlock()
	return t
}

func (c *virtualClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	c.cur = c.cur.Add(d)
	t := c.cur
	c.mu.Unlock()
	return t
}

type webrtcTracePeer interface {
	net.PacketConn
	WriteToVideoSlice(p []byte, addr net.Addr, marker bool, sameTS bool) (n int, err error)
	SendOpusKeepalive(addr net.Addr) error
	SendRTCPCompound(addr net.Addr, includeFeedback bool) error
	SendAudioRTCPCompound(addr net.Addr) error
	SendTWCCFeedback(addr net.Addr) error
}

type simEventKind int

const (
	evtClientOpus simEventKind = iota
	evtServerOpus
	evtServerVideoFrame
	evtClientVideoFrame
	evtVideoSlice
	evtClientRTCP
	evtServerRTCP
	evtClientAudioRTCP
	evtServerAudioRTCP
	evtClientTWCC
	evtServerTWCC
	evtDeliverToServer
	evtDeliverToClient
)

type simEvent struct {
	at       time.Duration
	kind     simEventKind
	fromSrv  bool
	payload  []byte
	marker   bool
	sameTS   bool
	verifyRx bool
	toAddr   net.Addr
}

func makeRandomSlice(n int) []byte {
	b := make([]byte, n)
	b[0] = 0x43
	_, _ = rand.Read(b[1:])
	return b
}

func scheduleVideoFrameSlices(events *[]simEvent, baseAt time.Duration, fromSrv bool, isKeyframe bool, verifyFirst bool, customFirstPayload []byte) {
	// Natural VBR frame slice distribution: keyframes ~7-11 KB across 7-11 slices, interframes 1-3 slices
	sliceCount := 1
	if isKeyframe {
		sliceCount = randRange(7, 11)
	} else {
		roll := randIntn(100)
		if roll < 58 {
			sliceCount = 1
		} else if roll < 88 {
			sliceCount = 2
		} else {
			sliceCount = 3
		}
	}

	curAt := baseAt
	for i := 0; i < sliceCount; i++ {
		var pkt []byte
		if i == 0 && len(customFirstPayload) > 0 {
			pkt = customFirstPayload
		} else if sliceCount == 1 {
			if fromSrv {
				pkt = makeRandomSlice(randRange(380, 890))
			} else {
				pkt = makeRandomSlice(randRange(310, 770))
			}
		} else if i < sliceCount-1 {
			if fromSrv {
				pkt = makeRandomSlice(randRange(920, 1220))
			} else {
				pkt = makeRandomSlice(randRange(820, 1180))
			}
		} else {
			if fromSrv {
				pkt = makeRandomSlice(randRange(360, 860))
			} else {
				pkt = makeRandomSlice(randRange(290, 710))
			}
		}

		*events = append(*events, simEvent{
			at:       curAt,
			kind:     evtVideoSlice,
			fromSrv:  fromSrv,
			payload:  pkt,
			marker:   i == sliceCount-1,
			sameTS:   i > 0,
			verifyRx: verifyFirst && i == 0,
		})
		curAt += time.Duration(randRange(310, 620)) * time.Microsecond
	}
}

type rxBarrierConn struct {
	net.PacketConn
	armed     atomic.Bool
	awaitNext atomic.Bool
	doneCh    chan struct{}
}

func newRxBarrierConn(inner net.PacketConn) *rxBarrierConn {
	return &rxBarrierConn{
		PacketConn: inner,
		doneCh:     make(chan struct{}, 4),
	}
}

func (r *rxBarrierConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if r.awaitNext.Swap(false) {
		select {
		case r.doneCh <- struct{}{}:
		default:
		}
	}
	n, addr, err := r.PacketConn.ReadFrom(p)
	if err == nil && r.armed.Load() {
		r.awaitNext.Store(true)
	}
	return n, addr, err
}

func (r *rxBarrierConn) drainDone() {
	for {
		select {
		case <-r.doneCh:
		default:
			return
		}
	}
}

func (r *rxBarrierConn) waitProcessed(timeout time.Duration) {
	select {
	case <-r.doneCh:
	case <-time.After(timeout):
	}
}

type stagedPacket struct {
	data []byte
	addr net.Addr
}

type stagedWireConn struct {
	net.PacketConn
	onDirect func([]byte, net.Addr)
	mu       sync.Mutex
	staging  bool
	staged   []stagedPacket
}

func (s *stagedWireConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.mu.Lock()
	staging := s.staging
	if staging {
		cp := make([]byte, len(p))
		copy(cp, p)
		s.staged = append(s.staged, stagedPacket{data: cp, addr: addr})
		s.mu.Unlock()
		return len(p), nil
	}
	s.mu.Unlock()
	if s.onDirect != nil {
		s.onDirect(p, addr)
	}
	return s.PacketConn.WriteTo(p, addr)
}

func (s *stagedWireConn) popStaged() []stagedPacket {
	s.mu.Lock()
	out := s.staged
	s.staged = nil
	s.mu.Unlock()
	return out
}

type wireDelayModel struct {
	curNs  time.Duration
	prevAt time.Duration
}

func (w *wireDelayModel) nextDelivery(txAt time.Duration) time.Duration {
	if w.curNs == 0 {
		w.curNs = time.Duration(randRange(10400, 12400)) * time.Microsecond
	} else {
		w.curNs += time.Duration(randRange(-380, 380)) * time.Microsecond
		if w.curNs < 9400*time.Microsecond {
			w.curNs = 9400 * time.Microsecond
		} else if w.curNs > 13600*time.Microsecond {
			w.curNs = 13600 * time.Microsecond
		}
	}
	at := txAt + w.curNs
	if at <= w.prevAt {
		at = w.prevAt + time.Duration(randRange(90, 210))*time.Microsecond
	}
	w.prevAt = at
	return at
}

func TestGenerateFullWebRTCNeuralInspectionTrace(t *testing.T) {
	// 1. Setup local sockets
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
	clientAddr := clientUDP.LocalAddr().(*net.UDPAddr)

	baseTime := time.Now().Truncate(time.Second)
	simClock := newVirtualClock(baseTime)

	var packetsMu sync.Mutex
	var packets []*capturedPacket
	var handshakePhase = true
	var lastDirIsServer bool
	firstPacket := true

	var traceKeysMu sync.RWMutex
	var cliTxCtx, srvTxCtx *srtpContext

	// Intercept and record every wire datagram using the same synchronized clock as RTP timestamps & abs-send-time
	recordPacket := func(fromServer bool, raw []byte) {
		packetsMu.Lock()
		defer packetsMu.Unlock()

		pkt := make([]byte, len(raw))
		copy(pkt, raw)

		src := clientAddr.String()
		dst := serverAddr.String()
		if fromServer {
			src = serverAddr.String()
			dst = clientAddr.String()
		}

		var rel time.Duration
		if firstPacket {
			rel = 0
			firstPacket = false
		} else if handshakePhase {
			var step time.Duration
			if fromServer != lastDirIsServer {
				step = time.Duration(22000+(int(pkt[0])%5)*700+(int(pkt[len(pkt)-1])%900)) * time.Microsecond
			} else {
				step = time.Duration(420+(int(pkt[len(pkt)-1])%350)) * time.Microsecond
			}
			rel = simClock.Advance(step).Sub(baseTime)
		} else {
			rel = simClock.Now().Sub(baseTime)
		}
		lastDirIsServer = fromServer

		traceKeysMu.RLock()
		dirSRTCP := cliTxCtx
		if fromServer {
			dirSRTCP = srvTxCtx
		}
		traceKeysMu.RUnlock()

		cp := &capturedPacket{
			index:   len(packets) + 1,
			timeRel: rel,
			src:     src,
			dst:     dst,
			data:    pkt,
			entropy: calculateEntropy(pkt),
		}
		dissectPacket(cp, dirSRTCP)
		packets = append(packets, cp)
	}

	cliRx := newRxBarrierConn(clientUDP)
	srvRx := newRxBarrierConn(serverUDP)

	stagedClientUDP := &stagedWireConn{
		PacketConn: cliRx,
		onDirect: func(b []byte, a net.Addr) {
			recordPacket(false, b)
		},
	}

	stagedServerUDP := &stagedWireConn{
		PacketConn: srvRx,
		onDirect: func(b []byte, a net.Addr) {
			recordPacket(true, b)
		},
	}

	traceSecret := DeriveSTUNSecret("trace-session-credential")
	serverRaw := wrapServerPacketConnCustom(stagedServerUDP, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{traceSecret},
	}, simClock.Now, true)
	defer serverRaw.Close()
	clientRaw := wrapClientPacketConnCustom(stagedClientUDP, ClientConfig{
		STUNSecret: traceSecret,
	}, simClock.Now, true)
	defer clientRaw.Close()

	if sc, ok := serverRaw.(*ServerPacketConn); ok {
		sc.onKeys = func(_ string, tx, _ *srtpContext) {
			traceKeysMu.Lock()
			srvTxCtx = tx
			traceKeysMu.Unlock()
		}
	} else if scu, ok := serverRaw.(*ServerPacketConnUDP); ok {
		scu.onKeys = func(_ string, tx, _ *srtpContext) {
			traceKeysMu.Lock()
			srvTxCtx = tx
			traceKeysMu.Unlock()
		}
	}
	if cc, ok := clientRaw.(*ClientPacketConn); ok {
		cc.onKeys = func(_ string, tx, _ *srtpContext) {
			traceKeysMu.Lock()
			cliTxCtx = tx
			traceKeysMu.Unlock()
		}
	} else if ccu, ok := clientRaw.(*ClientPacketConnUDP); ok {
		ccu.onKeys = func(_ string, tx, _ *srtpContext) {
			traceKeysMu.Lock()
			cliTxCtx = tx
			traceKeysMu.Unlock()
		}
	}

	serverConn := serverRaw.(webrtcTracePeer)
	clientConn := clientRaw.(webrtcTracePeer)
	clientConnector := clientRaw.(interface{ Connect(net.Addr) })

	stopCh := make(chan struct{})
	defer close(stopCh)

	// Client reader loop (processes DTLS flights + receives video/audio payloads, silently dropping Opus CN keepalives)
	clientReceived := make(chan []byte, 512)
	go func() {
		buf := make([]byte, 4096)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, _, rErr := clientConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case clientReceived <- pkt:
					default:
					}
				}
			}
		}
	}()

	// Server reader loop (handles STUN/DTLS + receives QUIC payloads, silently dropping Opus CN keepalives)
	serverReceived := make(chan []byte, 512)
	go func() {
		buf := make([]byte, 4096)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case serverReceived <- pkt:
					default:
					}
				}
			}
		}
	}()

	// 2. Establish WebRTC ICE STUN + DTLS 1.2 session cleanly before media starts
	clientConnector.Connect(serverAddr)

	packetsMu.Lock()
	handshakePhase = false
	packetsMu.Unlock()

	stagedClientUDP.mu.Lock()
	stagedClientUDP.staging = true
	stagedClientUDP.mu.Unlock()
	stagedServerUDP.mu.Lock()
	stagedServerUDP.staging = true
	stagedServerUDP.mu.Unlock()
	cliRx.armed.Store(true)
	srvRx.armed.Store(true)

	// Align simClock with media packet emission + simulated ~22ms full-duplex network RTT
	simClock.Advance(time.Duration(randRange(16, 23)) * time.Millisecond)
	clientOpusAnchor := simClock.Now().Sub(baseTime)

	// Build realistic HTTP GET request carried in an early uplink VP8 frame
	rawHTTPRequest := []byte("GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Encoding: gzip, deflate, br\r\n\r\n")
	quicClientPacket := make([]byte, 1+8+2+len(rawHTTPRequest)+16)
	quicClientPacket[0] = 0x43
	_, _ = rand.Read(quicClientPacket[1:9])
	binary.BigEndian.PutUint16(quicClientPacket[9:11], 1)
	copy(quicClientPacket[11:], rawHTTPRequest)
	_, _ = rand.Read(quicClientPacket[11+len(rawHTTPRequest):])

	// Event-driven full-duplex simulation: no nested clock advances colliding with concurrent tracks
	const callDuration = 1280 * time.Millisecond
	callEnd := clientOpusAnchor + callDuration

	serverOpusAnchor := clientOpusAnchor + time.Duration(randRange(6500, 12500))*time.Microsecond
	clientOpusSlot := 0
	serverOpusSlot := 0

	nextServerVideoAt := clientOpusAnchor + time.Duration(randRange(4500, 9500))*time.Microsecond
	nextClientVideoAt := clientOpusAnchor + time.Duration(randRange(11000, 18000))*time.Microsecond

	var upDelay, downDelay wireDelayModel
	var events []simEvent
	flushStaged := func(txAt time.Duration) {
		for _, sp := range stagedClientUDP.popStaged() {
			recordPacket(false, sp.data)
			events = append(events, simEvent{
				at:      upDelay.nextDelivery(txAt),
				kind:    evtDeliverToServer,
				payload: sp.data,
				toAddr:  sp.addr,
			})
		}
		for _, sp := range stagedServerUDP.popStaged() {
			events = append(events, simEvent{
				at:      downDelay.nextDelivery(txAt),
				kind:    evtDeliverToClient,
				payload: sp.data,
				toAddr:  sp.addr,
			})
		}
	}

	events = append(events,
		simEvent{at: clientOpusAnchor, kind: evtClientOpus},
		simEvent{at: serverOpusAnchor + time.Duration(randRange(-550, 550))*time.Microsecond, kind: evtServerOpus},
		simEvent{at: nextServerVideoAt, kind: evtServerVideoFrame},
		simEvent{at: nextClientVideoAt, kind: evtClientVideoFrame},
		simEvent{at: clientOpusAnchor + time.Duration(randRange(170, 235))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond, kind: evtClientTWCC},
		simEvent{at: clientOpusAnchor + time.Duration(randRange(205, 280))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond, kind: evtServerTWCC},
		simEvent{at: clientOpusAnchor + time.Duration(randRange(310, 420))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond, kind: evtClientAudioRTCP},
		simEvent{at: clientOpusAnchor + time.Duration(randRange(450, 560))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond, kind: evtServerAudioRTCP},
		simEvent{at: clientOpusAnchor + time.Duration(randRange(520, 660))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond, kind: evtClientRTCP},
		simEvent{at: clientOpusAnchor + time.Duration(randRange(670, 830))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond, kind: evtServerRTCP},
	)

	srvVideoFrameNum := 0
	srvNextKF := randRange(24, 34)
	cliVideoFrameNum := 0
	sentHTTP := false
	expectedClientData := 0
	expectedServerData := 0
	receivedServerData := 0
	receivedClientData := 0
	var httpDelivered bool

	for len(events) > 0 {
		// Pop earliest scheduled event
		bestIdx := 0
		for i := 1; i < len(events); i++ {
			if events[i].at < events[bestIdx].at {
				bestIdx = i
			}
		}
		ev := events[bestIdx]
		events[bestIdx] = events[len(events)-1]
		events = events[:len(events)-1]

		if ev.at > callEnd && ev.kind != evtDeliverToServer && ev.kind != evtDeliverToClient {
			continue
		}

		curRel := simClock.Now().Sub(baseTime)
		if ev.at > curRel {
			simClock.Advance(ev.at - curRel)
		}

		switch ev.kind {
		case evtClientOpus:
			if clientOpusSlot == 0 || randBoolPct(24) {
				_, _ = clientConn.WriteTo(makeRandomSlice(randRange(44, 110)), serverAddr)
				expectedClientData++
			} else {
				_ = clientConn.SendOpusKeepalive(serverAddr)
			}
			flushStaged(ev.at)
			clientOpusSlot++
			nextSlotAt := clientOpusAnchor + time.Duration(clientOpusSlot)*20*time.Millisecond + time.Duration(randRange(-650, 650))*time.Microsecond
			events = append(events, simEvent{at: nextSlotAt, kind: evtClientOpus})

		case evtServerOpus:
			if randBoolPct(22) {
				_, _ = serverConn.WriteTo(makeRandomSlice(randRange(46, 114)), clientAddr)
				expectedServerData++
			} else {
				_ = serverConn.SendOpusKeepalive(clientAddr)
			}
			flushStaged(ev.at)
			serverOpusSlot++
			nextSlotAt := serverOpusAnchor + time.Duration(serverOpusSlot)*20*time.Millisecond + time.Duration(randRange(-650, 650))*time.Microsecond
			events = append(events, simEvent{at: nextSlotAt, kind: evtServerOpus})

		case evtServerVideoFrame:
			isKF := srvVideoFrameNum == 0 || srvVideoFrameNum >= srvNextKF
			if isKF && srvVideoFrameNum > 0 {
				srvNextKF = srvVideoFrameNum + randRange(24, 34)
			}
			scheduleVideoFrameSlices(&events, ev.at, true, isKF, false, nil)
			srvVideoFrameNum++
			// Natural ~30fps encoder/pacer jitter: 30.8..36.1 ms (avg ~33.33ms)
			nextAt := ev.at + time.Duration(randRange(30800, 36100))*time.Microsecond
			events = append(events, simEvent{at: nextAt, kind: evtServerVideoFrame})

		case evtClientVideoFrame:
			isKF := cliVideoFrameNum == 0
			var customPayload []byte
			verifyHTTP := false
			if !sentHTTP {
				customPayload = quicClientPacket
				verifyHTTP = true
				sentHTTP = true
			}
			scheduleVideoFrameSlices(&events, ev.at, false, isKF, verifyHTTP, customPayload)
			cliVideoFrameNum++
			// ~24fps uplink camera stream with natural frame jitter: 38.5..45.2 ms
			nextAt := ev.at + time.Duration(randRange(38500, 45200))*time.Microsecond
			events = append(events, simEvent{at: nextAt, kind: evtClientVideoFrame})

		case evtVideoSlice:
			if ev.fromSrv {
				_, _ = serverConn.WriteToVideoSlice(ev.payload, clientAddr, ev.marker, ev.sameTS)
				expectedServerData++
			} else {
				_, _ = clientConn.WriteToVideoSlice(ev.payload, serverAddr, ev.marker, ev.sameTS)
				expectedClientData++
			}
			flushStaged(ev.at)

		case evtClientRTCP:
			_ = clientConn.SendRTCPCompound(serverAddr, randBoolPct(55))
			flushStaged(ev.at)
			events = append(events, simEvent{
				at:   ev.at + time.Duration(randRange(520, 730))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond,
				kind: evtClientRTCP,
			})

		case evtServerRTCP:
			_ = serverConn.SendRTCPCompound(clientAddr, randBoolPct(60))
			flushStaged(ev.at)
			events = append(events, simEvent{
				at:   ev.at + time.Duration(randRange(540, 760))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond,
				kind: evtServerRTCP,
			})

		case evtClientAudioRTCP:
			_ = clientConn.SendAudioRTCPCompound(serverAddr)
			flushStaged(ev.at)
			events = append(events, simEvent{
				at:   ev.at + time.Duration(randRange(540, 760))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond,
				kind: evtClientAudioRTCP,
			})

		case evtServerAudioRTCP:
			_ = serverConn.SendAudioRTCPCompound(clientAddr)
			flushStaged(ev.at)
			events = append(events, simEvent{
				at:   ev.at + time.Duration(randRange(560, 790))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond,
				kind: evtServerAudioRTCP,
			})

		case evtClientTWCC:
			_ = clientConn.SendTWCCFeedback(serverAddr)
			flushStaged(ev.at)
			events = append(events, simEvent{
				at:   ev.at + time.Duration(randRange(210, 330))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond,
				kind: evtClientTWCC,
			})

		case evtServerTWCC:
			_ = serverConn.SendTWCCFeedback(clientAddr)
			flushStaged(ev.at)
			events = append(events, simEvent{
				at:   ev.at + time.Duration(randRange(220, 340))*time.Millisecond + time.Duration(randRange(120, 880))*time.Microsecond,
				kind: evtServerTWCC,
			})

		case evtDeliverToServer:
			srvRx.drainDone()
			_, _ = clientUDP.WriteTo(ev.payload, ev.toAddr)
			srvRx.waitProcessed(500 * time.Millisecond)
			flushStaged(ev.at)

		case evtDeliverToClient:
			recordPacket(true, ev.payload)
			cliRx.drainDone()
			_, _ = serverUDP.WriteTo(ev.payload, ev.toAddr)
			cliRx.waitProcessed(500 * time.Millisecond)
			flushStaged(ev.at)
		}
	}

	// Drain client/server channels to confirm multi-slice VP8 frames, HTTP GET payload, and encrypted Opus decode cleanly
	deadline := time.After(600 * time.Millisecond)
drainLoop:
	for receivedClientData < expectedClientData || receivedServerData < expectedServerData {
		select {
		case pkt := <-clientReceived:
			if len(pkt) == 0 {
				t.Fatalf("unexpected 0-byte keepalive leak to client ReadFrom")
			}
			receivedServerData++
		case pkt := <-serverReceived:
			if len(pkt) == 0 {
				t.Fatalf("unexpected 0-byte keepalive leak to server ReadFrom")
			}
			if bytesEq(pkt, quicClientPacket) {
				httpDelivered = true
			}
			receivedClientData++
		case <-deadline:
			break drainLoop
		}
	}
	if !httpDelivered {
		t.Fatalf("client HTTP GET packet carried via VP8 track was not received cleanly")
	}
	if receivedClientData < 15 || receivedServerData < 15 {
		t.Fatalf("expected bidirectional RTP payloads decoded cleanly, got cli->srv=%d srv->cli=%d", receivedClientData, receivedServerData)
	}

	// 3. Verify wire-level protocol, cryptographic & statistical invariants
	packetsMu.Lock()
	copiedPackets := make([]*capturedPacket, len(packets))
	copy(copiedPackets, packets)
	packetsMu.Unlock()

	var srvVideoTimes, cliVideoTimes []time.Duration
	var srvVideoTS, cliVideoTS []uint32
	var srvVideoAbs, cliVideoAbs []uint32
	var clientOpusTimes, serverOpusTimes []time.Duration
	var clientOpusTS, serverOpusTS []uint32
	var opusTotal, opusWithPad, opusSizesCount int
	var opusLens []int
	var srtcpSRCount, srtcpTWCCCount int
	srtcpSizes := make(map[int]bool)
	srtcpSSRCs := make(map[uint32]bool)
	ssrcPkts := make(map[uint32]uint32)
	ssrcOctets := make(map[uint32]uint32)
	var clientTCCs, serverTCCs []uint16
	sawClientHello := false
	sawHelloVerify := false
	sawCertRequest := false
	sawClientMutualAuth := false
	var cliHelloRandoms [][]byte

	wireUnpaddedOctets := func(raw []byte, dirCtx *srtpContext) uint32 {
		extWords := 0
		if (raw[0]&rtpFlagExtension) != 0 && len(raw) >= rtpHeaderLen+4 && binary.BigEndian.Uint16(raw[rtpHeaderLen:rtpHeaderLen+2]) == rtpExtProfileOneByte {
			extWords = 1 + int(binary.BigEndian.Uint16(raw[rtpHeaderLen+2:rtpHeaderLen+4]))
		}
		hdrLen := rtpHeaderLen + extWords*4
		if len(raw) <= hdrLen+16 {
			return 0
		}
		ciphertext := raw[hdrLen:]
		if (raw[0] & rtpFlagPadding) == 0 {
			return uint32(len(ciphertext) - 16)
		}
		if dirCtx == nil || dirCtx.cipher == nil {
			return 0
		}
		seq := binary.BigEndian.Uint16(raw[2:4])
		ssrc := binary.BigEndian.Uint32(raw[8:12])
		buf := make([]byte, len(ciphertext))
		dec, decErr := dirCtx.cipher.decrypt(buf[:0], ciphertext, raw[:hdrLen], ssrc, 0, seq)
		if decErr != nil || len(dec) == 0 {
			return 0
		}
		padLen := int(dec[len(dec)-1])
		if padLen > 0 && padLen <= len(dec) {
			return uint32(len(dec) - padLen)
		}
		return uint32(len(dec))
	}

	traceKeysMu.RLock()
	cliVerCtx := cliTxCtx
	srvVerCtx := srvTxCtx
	traceKeysMu.RUnlock()

	for _, cp := range copiedPackets {
		raw := cp.data
		dirCtx := cliVerCtx
		if cp.src == serverAddr.String() {
			dirCtx = srvVerCtx
		}
		if isDTLSPacket(raw) && len(raw) >= dtlsRecordHeaderLen+12 && raw[0] == dtlsContentTypeHandshake {
			firstHS := raw[dtlsRecordHeaderLen]
			if firstHS == dtlsHandshakeClientHello {
				sawClientHello = true
				if len(raw) >= dtlsRecordHeaderLen+12+2+32 {
					rnd := make([]byte, 32)
					copy(rnd, raw[dtlsRecordHeaderLen+12+2:dtlsRecordHeaderLen+12+34])
					cliHelloRandoms = append(cliHelloRandoms, rnd)
				}
				ciphers, greaseCiphers, greaseGroups, hasSNI, alpnList, _, seenExtTypes := parseWireClientHello(raw[dtlsRecordHeaderLen+12:])
				if hasSNI {
					t.Fatalf("P2P WebRTC DTLS ClientHello unexpectedly carried server_name (SNI) extension")
				}
				if len(alpnList) > 0 {
					t.Fatalf("standard Chrome P2P WebRTC DTLS ClientHello should omit ALPN, got %v", alpnList)
				}
				if len(ciphers) < 12 || len(greaseCiphers) == 0 || len(greaseGroups) == 0 {
					t.Fatalf("expected Chrome BoringSSL profile with GREASE + >=12 ciphers, got total=%d greaseCiphers=%d greaseGroups=%d", len(ciphers), len(greaseCiphers), len(greaseGroups))
				}
				extDupCheck := make(map[uint16]bool)
				for _, et := range seenExtTypes {
					if extDupCheck[et] {
						t.Fatalf("duplicate TLS extension type 0x%04x in ClientHello", et)
					}
					extDupCheck[et] = true
				}
			} else if firstHS == 3 { // HelloVerifyRequest
				sawHelloVerify = true
			} else if firstHS == dtlsHandshakeServerHello {
				if fl := parseDTLSWireFlight(raw); fl.hasCertReq {
					sawCertRequest = true
				}
			} else if firstHS == 11 { // Client Certificate flight
				fl := parseDTLSWireFlight(raw)
				if fl.certDesc != "" && fl.ckeKeyLen > 0 && fl.hasCertVerify {
					sawClientMutualAuth = true
				}
			}
		}

		if len(raw) >= 28 && raw[0] >= 0x80 && raw[0] <= 0xBF {
			if raw[1] == PayloadTypeRTCPSR || raw[1] == PayloadTypeRTCPRTPFB {
				full, _, _, ok := decryptSRTCPCompoundWithCiphers(raw, dirCtx, nil, 0, 0)
				senderSSRC := binary.BigEndian.Uint32(raw[4:8])
				srtcpSizes[len(raw)] = true
				srtcpSSRCs[senderSSRC] = true
				if !ok || len(full) < 24 {
					t.Fatalf("expected valid RFC 7714 Section 9.2 SRTCP packet #%d, ok=%t len=%d", cp.index, ok, len(full))
				}
				if raw[1] == PayloadTypeRTCPSR {
					srWords := int(binary.BigEndian.Uint16(full[2:4]))
					sdesOff := (srWords + 1) * 4
					if len(full) < sdesOff+8 || full[1] != PayloadTypeRTCPSR || full[sdesOff+1] != PayloadTypeRTCPSDES {
						t.Fatalf("expected valid Compound SRTCP (SR+SDES), packet #%d sdesOff=%d len=%d", cp.index, sdesOff, len(full))
					}
					gotPkts := binary.BigEndian.Uint32(full[20:24])
					gotOcts := binary.BigEndian.Uint32(full[24:28])
					if gotPkts != ssrcPkts[senderSSRC] || gotOcts != ssrcOctets[senderSSRC] {
						t.Fatalf("SRTCP SR packet #%d SenderSSRC=0x%08x mismatch: SR=(%d pkts, %d octs) vs actual=(%d pkts, %d octs)",
							cp.index, senderSSRC, gotPkts, gotOcts, ssrcPkts[senderSSRC], ssrcOctets[senderSSRC])
					}
					srtcpSRCount++
				} else {
					if (full[0]&0x1F) != 15 || full[1] != PayloadTypeRTCPRTPFB {
						t.Fatalf("expected valid Reduced-Size TWCC Feedback (PT=205, FMT=15) at packet #%d", cp.index)
					}
					srtcpTWCCCount++
				}
				continue
			}

			pt := raw[1] & 0x7F
			ts := binary.BigEndian.Uint32(raw[4:8])
			ssrc := binary.BigEndian.Uint32(raw[8:12])
			ssrcPkts[ssrc]++
			ssrcOctets[ssrc] += wireUnpaddedOctets(raw, dirCtx)

			if tcc, hasTCC := extractWireTCC(raw); hasTCC {
				if cp.src == clientAddr.String() {
					clientTCCs = append(clientTCCs, tcc)
				} else {
					serverTCCs = append(serverTCCs, tcc)
				}
			}

			if pt == PayloadTypeVP8Video {
				absTS := (uint32(raw[20]) << 16) | (uint32(raw[21]) << 8) | uint32(raw[22])
				if cp.src == serverAddr.String() {
					srvVideoTimes = append(srvVideoTimes, cp.timeRel)
					srvVideoTS = append(srvVideoTS, ts)
					srvVideoAbs = append(srvVideoAbs, absTS)
				} else {
					cliVideoTimes = append(cliVideoTimes, cp.timeRel)
					cliVideoTS = append(cliVideoTS, ts)
					cliVideoAbs = append(cliVideoAbs, absTS)
				}
			} else if pt == PayloadTypeOpus {
				opusTotal++
				if (raw[0] & rtpFlagPadding) != 0 {
					opusWithPad++
				}
				opusLens = append(opusLens, len(raw))
				opusSizesCount++
				if cp.src == clientAddr.String() {
					clientOpusTimes = append(clientOpusTimes, cp.timeRel)
					clientOpusTS = append(clientOpusTS, ts)
				} else {
					serverOpusTimes = append(serverOpusTimes, cp.timeRel)
					serverOpusTS = append(serverOpusTS, ts)
				}
			}
		}
	}

	if srtcpSRCount < 4 || srtcpTWCCCount < 2 || len(srtcpSizes) < 3 || len(srtcpSSRCs) < 3 {
		t.Fatalf("expected diverse per-SSRC Compound SR + standalone TWCC SRTCP: sr=%d twcc=%d sizes=%d ssrcs=%d",
			srtcpSRCount, srtcpTWCCCount, len(srtcpSizes), len(srtcpSSRCs))
	}
	for role, seqs := range map[string][]uint16{"client": clientTCCs, "server": serverTCCs} {
		if len(seqs) == 0 || seqs[0] != 1 {
			t.Fatalf("%s expected Chrome libwebrtc Transport-CC to start at 1, got %v", role, seqs[:min(len(seqs), 5)])
		}
		for i := 1; i < len(seqs); i++ {
			if seqs[i] != seqs[i-1]+1 {
				t.Fatalf("%s Transport-CC gap at %d: %d -> %d", role, i, seqs[i-1], seqs[i])
			}
		}
	}

	if !sawClientHello || !sawHelloVerify || !sawCertRequest || !sawClientMutualAuth {
		t.Fatalf("incomplete RFC 6347/5763 mutual DTLS capture: ch=%t hvr=%t cr=%t cliCert=%t",
			sawClientHello, sawHelloVerify, sawCertRequest, sawClientMutualAuth)
	}
	if len(cliHelloRandoms) >= 2 && !bytes.Equal(cliHelloRandoms[0], cliHelloRandoms[1]) {
		t.Fatalf("post-HelloVerifyRequest ClientHello rotated ClientRandom unexpectedly")
	}
	if opusTotal > 0 && float64(opusWithPad)/float64(opusTotal) > 0.12 {
		t.Fatalf("too many Opus packets carried RTP padding flag P=true: %d/%d", opusWithPad, opusTotal)
	}
	if len(copiedPackets) == 0 || copiedPackets[len(copiedPackets)-1].timeRel < 1*time.Second {
		t.Fatalf("expected > 1s realistic call trace, got %v", copiedPackets[len(copiedPackets)-1].timeRel)
	}
	if len(clientOpusTS) < 40 || len(serverOpusTS) < 40 {
		t.Fatalf("expected continuous 20ms bidirectional Opus stream, got cli=%d srv=%d", len(clientOpusTS), len(serverOpusTS))
	}
	// Verify NO +1920 start jump or RTCP timer collision on Opus TS steps
	for i := 1; i < len(clientOpusTS); i++ {
		dt := clientOpusTimes[i] - clientOpusTimes[i-1]
		if dt < 17*time.Millisecond || dt > 23*time.Millisecond {
			t.Fatalf("client Opus packet %d jittered interval out of 20ms range: %v", i, dt)
		}
		if deltaTS := clientOpusTS[i] - clientOpusTS[i-1]; deltaTS != 960 {
			t.Fatalf("client Opus packet %d TS step = %d ticks (expected 960 @ 48kHz, dt=%v)", i, deltaTS, dt)
		}
	}
	for i := 1; i < len(serverOpusTS); i++ {
		dt := serverOpusTimes[i] - serverOpusTimes[i-1]
		if dt < 17*time.Millisecond || dt > 23*time.Millisecond {
			t.Fatalf("server Opus packet %d jittered interval out of 20ms range: %v", i, dt)
		}
		if deltaTS := serverOpusTS[i] - serverOpusTS[i-1]; deltaTS != 960 {
			t.Fatalf("server Opus packet %d TS step = %d ticks (expected 960 @ 48kHz, dt=%v)", i, deltaTS, dt)
		}
	}
	if len(srvVideoTS) < 20 || len(cliVideoTS) < 15 {
		t.Fatalf("expected bidirectional VP8 video streams, got srv=%d cli=%d", len(srvVideoTS), len(cliVideoTS))
	}
	verifyClockSync := func(label string, times []time.Duration, rtpTS, absTS []uint32) {
		firstV, lastV := 0, len(rtpTS)-1
		wallSpanSec := (times[lastV] - times[firstV]).Seconds()
		rtpSpanSec := float64(rtpTS[lastV]-rtpTS[firstV]) / 90000.0
		absDiff := (absTS[lastV] - absTS[firstV]) & 0x00FFFFFF
		absSpanSec := float64(absDiff) / 262144.0
		if math.Abs(rtpSpanSec-wallSpanSec) > 0.025 {
			t.Fatalf("%s 90kHz videoTS span %.4fs drifted from wall span %.4fs", label, rtpSpanSec, wallSpanSec)
		}
		if math.Abs(absSpanSec-wallSpanSec) > 0.015 {
			t.Fatalf("%s RFC 5450 abs-send-time span %.4fs drifted from wall span %.4fs", label, absSpanSec, wallSpanSec)
		}
	}
	verifyClockSync("server VP8", srvVideoTimes, srvVideoTS, srvVideoAbs)
	verifyClockSync("client VP8", cliVideoTimes, cliVideoTS, cliVideoAbs)

	outputLog := generateFormattedTrace(copiedPackets)

	dumpDir := os.Getenv("WEBRTC_DUMP_DIR")
	if dumpDir == "" {
		dumpDir = t.TempDir()
	}
	desktopPath := filepath.Join(dumpDir, "webrtc_traffic_dump.log")
	_ = os.MkdirAll(dumpDir, 0755)
	_ = os.WriteFile(desktopPath, []byte(outputLog), 0644)

	st := computeTraceStats(copiedPackets)
	recent := make([]LiveTracePacketMeta, 0, len(copiedPackets))
	for i := len(copiedPackets) - 1; i >= 0; i-- {
		p := copiedPackets[i]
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
		TraceFile:         "webrtc_traffic_dump.log",
		DurationMs:        float64(st.duration.Microseconds()) / 1000.0,
		CapturedPackets:   len(copiedPackets),
		TotalPacketsEver:  uint64(len(copiedPackets)),
		MaxPackets:        3000,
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
	if jb, jErr := json.Marshal(snap); jErr == nil {
		_ = os.WriteFile(filepath.Join(dumpDir, "webrtc_traffic_dump.json"), jb, 0644)
	}
	t.Logf("Saved trace log to: %s (%d packets, %.2fs duration)", desktopPath, len(copiedPackets), copiedPackets[len(copiedPackets)-1].timeRel.Seconds())

	fmt.Println("\n" + outputLog)
}

func bytesEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}


func TestLiveWireTracerRealSocketCapture(t *testing.T) {
	traceDir := t.TempDir()
	tracePath := filepath.Join(traceDir, "live_webrtc_trace.log")

	const secret = "live-wire-tracer-secret"
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server UDP: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	serverConn := WrapServerPacketConnWithConfig(serverUDP, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer serverConn.Close()

	clientConn := WrapClientPacketConnWithConfig(clientUDP, ClientConfig{
		STUNSecret:      secret,
		TraceFile:       tracePath,
		TraceMaxPackets: 500,
	})

	srvErr := make(chan error, 4)
	cliMsgs := make(chan string, 4)
	cliStop := make(chan struct{})
	var rwWG sync.WaitGroup
	rwWG.Add(2)
	go func() {
		defer rwWG.Done()
		buf := make([]byte, 2048)
		_ = serverConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, addr, rErr := serverConn.ReadFrom(buf)
		if rErr != nil {
			srvErr <- rErr
			return
		}
		if _, wErr := serverConn.WriteTo(append([]byte("pong:"), buf[:n]...), addr); wErr != nil {
			srvErr <- wErr
			return
		}
		_ = serverConn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
		for {
			if _, _, r2 := serverConn.ReadFrom(buf); r2 != nil {
				return
			}
		}
	}()
	go func() {
		defer rwWG.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-cliStop:
				return
			default:
			}
			_ = clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			rn, _, rErr := clientConn.ReadFrom(buf)
			if rErr != nil {
				if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			if rn > 0 {
				cliMsgs <- string(buf[:rn])
			}
		}
	}()

	if _, err := clientConn.WriteTo([]byte("ping-live-trace"), serverUDP.LocalAddr()); err != nil {
		close(cliStop)
		_ = clientConn.Close()
		rwWG.Wait()
		t.Fatalf("client WriteTo: %v", err)
	}

	select {
	case got := <-cliMsgs:
		if got != "pong:ping-live-trace" {
			close(cliStop)
			_ = clientConn.Close()
			rwWG.Wait()
			t.Fatalf("unexpected response %q", got)
		}
	case <-time.After(3 * time.Second):
		close(cliStop)
		_ = clientConn.Close()
		rwWG.Wait()
		t.Fatal("timeout waiting for pong:ping-live-trace")
	}

	time.Sleep(150 * time.Millisecond)
	close(cliStop)
	_ = clientConn.Close()
	rwWG.Wait()
	select {
	case e := <-srvErr:
		t.Fatalf("server loop error: %v", e)
	default:
	}

	rawTrace, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read generated live trace: %v", err)
	}
	text := string(rawTrace)
	for _, want := range []string{
		"SESSION SUMMARY & STATISTICAL ENTROPY PROFILE",
		"STUN Binding Request",
		"HelloVerifyRequest",
		"CertificateRequest",
		"END OF CAPTURE",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("live trace missing expected section %q\n--- TRACE HEAD ---\n%s", want, text[:min(len(text), 1800)])
		}
	}

	rawJSON, err := os.ReadFile(tracePath + ".live.json")
	if err != nil {
		t.Fatalf("read live snapshot json: %v", err)
	}
	var snap LiveTraceSnapshot
	if err := json.Unmarshal(rawJSON, &snap); err != nil {
		t.Fatalf("unmarshal live json: %v", err)
	}
	if !snap.SawSTUNBinding || !snap.SawClientHello || !snap.SawHelloVerify || !snap.SawCertRequest || !snap.SawSRTPActive {
		t.Fatalf("incomplete handshake flags in live snapshot: %+v", snap)
	}
	if snap.CapturedPackets == 0 || len(snap.RecentPackets) == 0 {
		t.Fatalf("expected non-zero captured/recent packets, got %+v", snap)
	}
}
