package webrtc

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/protocol/extension"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/stun/v3"
)

func TestSTUNActiveProbeResponse(t *testing.T) {
	// 1. Create a local server UDP socket wrapped with WebRTC ServerPacketConn
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	// 2. Client sends a STUN Binding Request probe (RFC 5389)
	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	var txID [12]byte
	copy(txID[:], "test12345678")

	req, err := stun.Build(
		stun.NewTransactionIDSetter(txID),
		stun.BindingRequest,
	)
	if err != nil {
		t.Fatalf("failed to build STUN request: %v", err)
	}

	// Send STUN probe to server
	_, err = clientUDP.WriteTo(req.Raw, serverAddr)
	if err != nil {
		t.Fatalf("failed to send STUN probe: %v", err)
	}

	// In the background, server calls ReadFrom (which automatically detects and handles STUN)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = serverConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _, rErr := serverConn.ReadFrom(buf)
		errCh <- rErr
	}()

	// 3. Client receives the STUN Binding Success Response
	clientBuf := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFrom(clientBuf)
	if err != nil {
		t.Fatalf("client did not receive STUN response: %v", err)
	}

	res := new(stun.Message)
	res.Raw = clientBuf[:n]
	if err := res.Decode(); err != nil {
		t.Fatalf("failed to decode STUN response: %v", err)
	}

	if res.Type != stun.BindingSuccess {
		t.Fatalf("expected STUN BindingSuccess, got %v", res.Type)
	}

	if res.TransactionID != txID {
		t.Fatalf("transaction ID mismatch: expected %v, got %v", txID, res.TransactionID)
	}

	var xorAddr stun.XORMappedAddress
	if err := xorAddr.GetFrom(res); err != nil {
		t.Fatalf("failed to get XOR-MAPPED-ADDRESS: %v", err)
	}

	clientLocalPort := clientUDP.LocalAddr().(*net.UDPAddr).Port
	if xorAddr.Port != clientLocalPort {
		t.Errorf("XOR-MAPPED-ADDRESS port mismatch: expected %d, got %d", clientLocalPort, xorAddr.Port)
	}
}

func TestWebRTCDualProtocolMultiplexing(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	// A. Standard Client (like Karing on iOS): sends raw QUIC
	stdClientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen standard client UDP: %v", err)
	}
	defer stdClientUDP.Close()

	// QUIC Long Header packet starts with 0xC0
	rawQUICPacket := []byte{0xC0, 0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB, 0xCC}
	_, err = stdClientUDP.WriteTo(rawQUICPacket, serverAddr)
	if err != nil {
		t.Fatalf("standard client send failed: %v", err)
	}

	serverBuf := make([]byte, 2048)
	n, addr, err := serverConn.ReadFrom(serverBuf)
	if err != nil {
		t.Fatalf("server ReadFrom failed: %v", err)
	}

	if !bytes.Equal(serverBuf[:n], rawQUICPacket) {
		t.Fatalf("standard QUIC packet was altered! Got %v", serverBuf[:n])
	}

	// Server replies to standard client
	replyPayload := []byte{0x40, 0x11, 0x22, 0x33} // QUIC Short Header
	_, err = serverConn.WriteTo(replyPayload, addr)
	if err != nil {
		t.Fatalf("server WriteTo standard client failed: %v", err)
	}

	replyBuf := make([]byte, 1024)
	rn, _, err := stdClientUDP.ReadFrom(replyBuf)
	if err != nil {
		t.Fatalf("standard client ReadFrom failed: %v", err)
	}
	if !bytes.Equal(replyBuf[:rn], replyPayload) {
		t.Fatalf("standard client received altered reply: %v", replyBuf[:rn])
	}

	// B. Aetheria True WebRTC Client: sends encapsulated RTP
	webrtcClientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen webrtc client UDP: %v", err)
	}
	defer webrtcClientUDP.Close()

	webrtcClient := WrapClientPacketConn(webrtcClientUDP)

	// Pump both ServerPacketConn and ClientPacketConn ReadFrom concurrently so STUN + DTLS completes.
	stopMux := make(chan struct{})
	defer close(stopMux)
	type pktWithAddr struct {
		data []byte
		addr net.Addr
	}
	srvInbox := make(chan pktWithAddr, 16)
	cliInbox := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopMux:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, waddr, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					srvInbox <- pktWithAddr{data: cp, addr: waddr}
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopMux:
				return
			default:
				_ = webrtcClient.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, _, rErr := webrtcClient.ReadFrom(buf)
				if rErr == nil && n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					cliInbox <- cp
				}
			}
		}
	}()

	// Large payload (>= 250 bytes) should use VP8 Video (PT 96)
	videoPayload := make([]byte, 800)
	for i := range videoPayload {
		videoPayload[i] = byte(i % 256)
	}

	_, err = webrtcClient.WriteTo(videoPayload, serverAddr)
	if err != nil {
		t.Fatalf("webrtc client WriteTo failed: %v", err)
	}

	var gotVideo pktWithAddr
	select {
	case gotVideo = <-srvInbox:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for server ReadFrom webrtc video payload")
	}
	if !bytes.Equal(gotVideo.data, videoPayload) {
		t.Fatalf("server did not properly de-frame video payload: got len %d, expected %d", len(gotVideo.data), len(videoPayload))
	}

	// Server replies to WebRTC client with large payload
	serverVideoReply := make([]byte, 1200)
	for i := range serverVideoReply {
		serverVideoReply[i] = byte((i + 42) % 256)
	}
	_, err = serverConn.WriteTo(serverVideoReply, gotVideo.addr)
	if err != nil {
		t.Fatalf("server WriteTo webrtc client failed: %v", err)
	}

	var cliGot []byte
	select {
	case cliGot = <-cliInbox:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for webrtc client ReadFrom video reply")
	}
	if !bytes.Equal(cliGot, serverVideoReply) {
		t.Fatalf("webrtc client received corrupted video reply")
	}

	// Small payload (< 250 bytes) should use Opus Audio (PT 111)
	audioPayload := []byte("small-keepalive-ping")
	_, err = webrtcClient.WriteTo(audioPayload, serverAddr)
	if err != nil {
		t.Fatalf("webrtc client audio WriteTo failed: %v", err)
	}

	var gotAudio pktWithAddr
	select {
	case gotAudio = <-srvInbox:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for server ReadFrom audio payload")
	}
	if !bytes.Equal(gotAudio.data, audioPayload) {
		t.Fatalf("audio payload altered: got %s, expected %s", gotAudio.data, audioPayload)
	}

	serverAudioReply := []byte("pong-audio-reply")
	_, err = serverConn.WriteTo(serverAudioReply, gotAudio.addr)
	if err != nil {
		t.Fatalf("server WriteTo audio failed: %v", err)
	}

	select {
	case cliGot = <-cliInbox:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for webrtc client audio ReadFrom")
	}
	if !bytes.Equal(cliGot, serverAudioReply) {
		t.Fatalf("audio reply altered")
	}
}

func TestWebRTCParallelConcurrency(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}

	serverConn := WrapServerPacketConn(serverUDP)
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	const numClients = 10
	const numPackets = 50

	var wg sync.WaitGroup
	wg.Add(numClients)

	// Server echo loop
	stopServer := make(chan struct{})
	var serverWG sync.WaitGroup
	serverWG.Add(1)
	defer func() {
		close(stopServer)
		_ = serverConn.Close()
		_ = serverUDP.Close()
		serverWG.Wait()
	}()
	go func() {
		defer serverWG.Done()
		buf := make([]byte, 4096)
		for {
			select {
			case <-stopServer:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, addr, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					select {
					case <-stopServer:
						return
					default:
						_, _ = serverConn.WriteTo(buf[:n], addr)
					}
				}
			}
		}
	}()

	for i := 0; i < numClients; i++ {
		go func(clientID int) {
			defer wg.Done()
			cUDP, cErr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if cErr != nil {
				t.Errorf("client %d listen failed: %v", clientID, cErr)
				return
			}

			var cConn net.PacketConn = cUDP
			if clientID%2 == 0 {
				cConn = WrapClientPacketConn(cUDP)
			}

			payload := make([]byte, 300+clientID*20)
			for p := range payload {
				payload[p] = byte(clientID + p)
			}

			recvCh := make(chan []byte, numPackets+4)
			stopClient := make(chan struct{})
			var readerWG sync.WaitGroup
			readerWG.Add(1)
			defer func() {
				close(stopClient)
				_ = cConn.Close()
				_ = cUDP.Close()
				readerWG.Wait()
			}()
			go func() {
				defer readerWG.Done()
				recvBuf := make([]byte, 4096)
				for {
					select {
					case <-stopClient:
						return
					default:
						_ = cConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
						rn, _, rnErr := cConn.ReadFrom(recvBuf)
						if rnErr == nil && rn > 0 {
							cp := make([]byte, rn)
							copy(cp, recvBuf[:rn])
							recvCh <- cp
						}
					}
				}
			}()

			for pkt := 0; pkt < numPackets; pkt++ {
				_, wErr := cConn.WriteTo(payload, serverAddr)
				if wErr != nil {
					t.Errorf("client %d write failed: %v", clientID, wErr)
					return
				}
				select {
				case got := <-recvCh:
					if !bytes.Equal(got, payload) {
						t.Errorf("client %d received mismatched echo", clientID)
						return
					}
				case <-time.After(3 * time.Second):
					t.Errorf("client %d timed out waiting for echo", clientID)
					return
				}
			}
		}(i)
	}

	wg.Wait()
}

func TestRTPDynamicPaddingAndEntropy(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	clientConn := WrapClientPacketConn(clientUDP)

	stopPad := make(chan struct{})
	defer close(stopPad)
	type padMsg struct {
		data []byte
		addr net.Addr
	}
	srvInbox := make(chan padMsg, 8)
	cliInbox := make(chan []byte, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopPad:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, addr, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					srvInbox <- padMsg{data: cp, addr: addr}
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopPad:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, _, rErr := clientConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					cliInbox <- cp
				}
			}
		}
	}()

	// Test A: Small Audio Packet (Opus, < 250 bytes)
	audioPayload := []byte("secret-opus-audio-voice-data")
	_, err = clientConn.WriteTo(audioPayload, serverAddr)
	if err != nil {
		t.Fatalf("failed to write audio: %v", err)
	}

	var gotAudio padMsg
	select {
	case gotAudio = <-srvInbox:
	case <-time.After(3 * time.Second):
		t.Fatalf("server failed to read audio")
	}
	if !bytes.Equal(gotAudio.data, audioPayload) {
		t.Fatalf("audio payload mismatched after padding: got %v, want %v", gotAudio.data, audioPayload)
	}

	// Server echoes back with server-side padding
	_, err = serverConn.WriteTo(gotAudio.data, gotAudio.addr)
	if err != nil {
		t.Fatalf("server echo failed: %v", err)
	}

	select {
	case cliGot := <-cliInbox:
		if !bytes.Equal(cliGot, audioPayload) {
			t.Fatalf("client received corrupt echo payload")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("client failed to read echo")
	}

	// Test B: Video Packet (>= 250 bytes)
	videoPayload := make([]byte, 1100)
	for i := range videoPayload {
		videoPayload[i] = byte(i % 256)
	}
	_, err = clientConn.WriteTo(videoPayload, serverAddr)
	if err != nil {
		t.Fatalf("failed to write video: %v", err)
	}

	select {
	case gotVideo := <-srvInbox:
		if !bytes.Equal(gotVideo.data, videoPayload) {
			t.Fatalf("video payload corrupted after dynamic padding")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("server failed to read video")
	}
}

func TestSessionRotationSeamless(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	wrapped := WrapClientPacketConn(clientUDP)
	rotator := wrapped.(interface{ RotateSession() })

	stopRot := make(chan struct{})
	defer close(stopRot)
	srvInbox := make(chan []byte, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopRot:
				return
			default:
				_ = wrapped.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				_, _, _ = wrapped.ReadFrom(buf)
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopRot:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					srvInbox <- cp
				}
			}
		}
	}()

	// Send before rotation
	p1 := []byte("packet-before-rotation")
	if _, wErr := wrapped.WriteTo(p1, serverAddr); wErr != nil {
		t.Fatalf("write before rotation failed: %v", wErr)
	}

	select {
	case got := <-srvInbox:
		if !bytes.Equal(got, p1) {
			t.Fatalf("failed read before rotation: got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for pre-rotation packet")
	}

	// Rotate session
	rotator.RotateSession()

	// Send after rotation
	p2 := []byte("packet-after-rotation")
	if _, wErr := wrapped.WriteTo(p2, serverAddr); wErr != nil {
		t.Fatalf("write after rotation failed: %v", wErr)
	}

	select {
	case got := <-srvInbox:
		if !bytes.Equal(got, p2) {
			t.Fatalf("failed read after rotation: got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for post-rotation packet")
	}
}

func TestDTLSHandshakeCompleteFlow(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	clientConn := WrapClientPacketConn(clientUDP)

	// Background client reader loop (required to process DTLS flights from server)
	stopCh := make(chan struct{})
	defer close(stopCh)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				_, _, _ = clientConn.ReadFrom(buf)
			}
		}
	}()

	// Server reading loop
	receivedCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					data := make([]byte, n)
					copy(data, buf[:n])
					receivedCh <- data
					return
				}
			}
		}
	}()

	// Send data from client. This triggers DTLS Handshake -> RTP data transmission.
	payload := []byte("dtls-webrtc-handshake-verified")
	startTime := time.Now()
	_, err = clientConn.WriteTo(payload, serverAddr)
	if err != nil {
		t.Fatalf("failed to write payload: %v", err)
	}

	select {
	case received := <-receivedCh:
		elapsed := time.Since(startTime)
		if !bytes.Equal(received, payload) {
			t.Fatalf("received payload mismatch: expected %q, got %q", payload, received)
		}
		t.Logf("DTLS Handshake and WebRTC RTP transmission completed successfully in %v!", elapsed)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for DTLS handshake and data exchange")
	}
}

func TestStrictStealthDropsPlainQUIC(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	secret := DeriveSTUNSecret("strict-stealth-pass")
	serverConn := WrapServerPacketConnWithConfig(serverUDP, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer serverConn.Close()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	// 1. Send plain QUIC Initial packet (0xC0...) simulating an active censor probe
	plainQUIC := []byte{0xC0, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04}
	if _, err = clientUDP.WriteTo(plainQUIC, serverAddr); err != nil {
		t.Fatalf("failed to write plain QUIC: %v", err)
	}

	buf := make([]byte, 2048)
	_ = serverConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, _, rErr := serverConn.ReadFrom(buf)
	if rErr == nil && n > 0 {
		t.Fatalf("expected plain QUIC packet to be dropped in strict mode, but received %d bytes", n)
	}

	// 2. Unsignaled RTP packet before STUN/DTLS must be dropped in strict mode
	rtpPkt := make([]byte, 12+16)
	rtpPkt[0] = 0x80 // V=2, P=0
	rtpPkt[1] = 96   // VP8
	copy(rtpPkt[12:], []byte("unsignaled-rtp!"))
	if _, err = clientUDP.WriteTo(rtpPkt, serverAddr); err != nil {
		t.Fatalf("failed to write unsignaled RTP: %v", err)
	}

	_ = serverConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, _, rErr = serverConn.ReadFrom(buf)
	if rErr == nil && n > 0 {
		t.Fatalf("expected unsignaled RTP to be dropped in strict mode, but received %d bytes", n)
	}

	// 3. Hardcoded legacy "aetheria" secret must be rejected with 401 and leave stateSignaled unset
	wrongReq, err := buildSTUNBindingRequest("probe_user:1234", "aetheria")
	if err != nil {
		t.Fatalf("failed to build wrong-secret STUN request: %v", err)
	}
	if _, err = clientUDP.WriteTo(wrongReq, serverAddr); err != nil {
		t.Fatalf("failed to send wrong-secret STUN probe: %v", err)
	}
	_ = serverConn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	_, _, _ = serverConn.ReadFrom(buf)

	respBuf := make([]byte, 512)
	_ = clientUDP.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _, err = clientUDP.ReadFrom(respBuf)
	if err == nil {
		t.Fatal("expected blackhole silence (no 401 response) for wrong secret in strict mode")
	}

	// 4. Even after valid STUN authentication, forged SRTP prior to completed DTLS handshake must fail closed
	goodReq, err := buildSTUNBindingRequest("auth_user:5678", secret)
	if err != nil {
		t.Fatalf("failed to build valid STUN request: %v", err)
	}
	if _, err = clientUDP.WriteTo(goodReq, serverAddr); err != nil {
		t.Fatalf("failed to send valid STUN probe: %v", err)
	}
	_ = serverConn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	_, _, _ = serverConn.ReadFrom(buf)

	_ = clientUDP.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	rn, _, err := clientUDP.ReadFrom(respBuf)
	if err != nil {
		t.Fatalf("expected STUN BindingSuccess response: %v", err)
	}
	okMsg := new(stun.Message)
	okMsg.Raw = respBuf[:rn]
	if err := okMsg.Decode(); err != nil || okMsg.Type != stun.BindingSuccess {
		t.Fatalf("expected STUN BindingSuccess, got type=%v err=%v", okMsg.Type, err)
	}
	_ = clientUDP.SetReadDeadline(time.Time{})
	_ = serverConn.SetReadDeadline(time.Time{})

	// Send pre-DTLS fake RTP packet -> must be dropped cleanly because DTLS-SRTP keys don't exist yet
	if _, err = clientUDP.WriteTo(rtpPkt, serverAddr); err != nil {
		t.Fatalf("failed to send pre-DTLS RTP: %v", err)
	}
	_ = serverConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, _, rErr = serverConn.ReadFrom(buf)
	if rErr == nil && n > 0 {
		t.Fatalf("expected pre-DTLS RTP packet to be dropped fail-closed, got %d bytes", n)
	}

	// 5. Real authenticated ClientPacketConn completes STUN + DTLS EKM and delivers encrypted SRTP
	authClientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen auth client UDP: %v", err)
	}
	defer authClientUDP.Close()
	authClient := WrapClientPacketConnWithConfig(authClientUDP, ClientConfig{STUNSecret: secret})
	defer authClient.Close()

	srvGot := make(chan []byte, 1)
	stopStrict := make(chan struct{})
	defer close(stopStrict)
	go func() {
		sBuf := make([]byte, 2048)
		for {
			select {
			case <-stopStrict:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				sn, _, sErr := serverConn.ReadFrom(sBuf)
				if sErr == nil && sn > 0 {
					cp := make([]byte, sn)
					copy(cp, sBuf[:sn])
					srvGot <- cp
					return
				}
			}
		}
	}()
	go func() {
		cBuf := make([]byte, 2048)
		for {
			select {
			case <-stopStrict:
				return
			default:
				_ = authClient.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				_, _, _ = authClient.ReadFrom(cBuf)
			}
		}
	}()

	want := []byte("valid-dtls-ekm-opus")
	if _, err = authClient.WriteTo(want, serverAddr); err != nil {
		t.Fatalf("authenticated client WriteTo failed: %v", err)
	}
	select {
	case got := <-srvGot:
		if !bytes.Equal(got, want) {
			t.Fatalf("payload mismatch in strict mode: %q", string(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for authenticated SRTP payload in strict mode")
	}
}

func TestPionDTLSEndToEndDemux(t *testing.T) {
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

	serverDemux := newDTLSDemuxConn(serverUDP, clientAddr)
	clientDemux := newDTLSDemuxConn(clientUDP, serverAddr)

	// Pump packets between UDP sockets and Demux conns
	stopCh := make(chan struct{})
	defer close(stopCh)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverUDP.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, addr, rErr := serverUDP.ReadFrom(buf)
				if rErr == nil && n > 0 {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case serverDemux.inCh <- pkt:
					default:
					}
					_ = addr
				}
			}
		}
	}()

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientUDP.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, addr, rErr := clientUDP.ReadFrom(buf)
				if rErr == nil && n > 0 {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case clientDemux.inCh <- pkt:
					default:
					}
					_ = addr
				}
			}
		}
	}()

	serverCert := getPionTLSCertificate()
	serverCfg := &dtls.Config{
		Certificates: []tls.Certificate{serverCert},
		CipherSuites: []dtls.CipherSuiteID{
			dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		ExtendedMasterSecret: dtls.RequestExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AEAD_AES_128_GCM,
		},
		InsecureSkipVerifyHello: true,
		FlightInterval:          50 * time.Millisecond,
	}

	serverDone := make(chan error, 1)
	go func() {
		sConn, sErr := dtls.Server(serverDemux, clientAddr, serverCfg)
		if sErr != nil {
			serverDone <- sErr
			return
		}
		defer sConn.Close()
		serverDone <- nil
	}()

	clientCfg := &dtls.Config{
		InsecureSkipVerify: true,
		CipherSuites: []dtls.CipherSuiteID{
			dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		ExtendedMasterSecret: dtls.RequestExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AEAD_AES_128_GCM,
		},
		FlightInterval: 50 * time.Millisecond,
	}

	cConn, cErr := dtls.Client(clientDemux, serverAddr, clientCfg)
	if cErr != nil {
		t.Fatalf("dtls.Client handshake failed: %v", cErr)
	}
	defer cConn.Close()

	select {
	case sErr := <-serverDone:
		if sErr != nil {
			t.Fatalf("dtls.Server handshake failed: %v", sErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for dtls.Server")
	}

	t.Logf("SUCCESS: Pion DTLS Client and Server completed full RFC 6347 handshake over dtlsDemuxConn!")
}

func TestActiveProbeScannerAgainstServerPacketConn(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	// Strict mode active probe protection
	serverConn := WrapServerPacketConnWithOptions(serverUDP, true)
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	stopCh := make(chan struct{})
	defer close(stopCh)

	// Background server reader loop (standard Hysteria QUIC server loop)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				_, _, _ = serverConn.ReadFrom(buf)
			}
		}
	}()

	// Scanner simulates GFW / active censor probe attempting full DTLS 1.2 handshake
	scannerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen scanner UDP: %v", err)
	}
	defer scannerUDP.Close()

	scannerDemux := newDTLSDemuxConn(scannerUDP, serverAddr)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = scannerUDP.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, addr, rErr := scannerUDP.ReadFrom(buf)
				if rErr == nil && n > 0 {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case scannerDemux.inCh <- pkt:
					default:
					}
					_ = addr
				}
			}
		}
	}()

	// First verify RFC 5763 mutual auth rejects a certless active probe scanner
	noCertUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen no-cert UDP: %v", err)
	}
	defer noCertUDP.Close()
	noCertDemux := newDTLSDemuxConn(noCertUDP, serverAddr)
	noCertDone := make(chan struct{})
	defer close(noCertDone)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			case <-noCertDone:
				return
			default:
				_ = noCertUDP.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, _, rErr := noCertUDP.ReadFrom(buf)
				if rErr == nil && n > 0 {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case noCertDemux.inCh <- pkt:
					default:
					}
				}
			}
		}
	}()

	noCertCfg := &dtls.Config{
		InsecureSkipVerify: true,
		CipherSuites: []dtls.CipherSuiteID{
			dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		ExtendedMasterSecret: dtls.RequestExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AEAD_AES_128_GCM,
		},
		FlightInterval: 50 * time.Millisecond,
	}
	noCertConn, err := dtls.Client(noCertDemux, serverAddr, noCertCfg)
	if err != nil {
		t.Fatalf("no-cert dtls.Client constructor failed: %v", err)
	}
	if hErr := noCertConn.Handshake(); hErr == nil {
		_ = noCertConn.Close()
		t.Fatalf("expected RFC 5763 RequireAnyClientCert to reject certless DTLS probe")
	}
	_ = noCertConn.Close()

	// Then verify a scanner presenting an ephemeral WebRTC certificate completes mutual DTLS 1.2 + HelloVerifyRequest
	scannerCfg := &dtls.Config{
		Certificates:       []tls.Certificate{getPionTLSCertificate()},
		InsecureSkipVerify: true,
		CipherSuites: []dtls.CipherSuiteID{
			dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		ExtendedMasterSecret: dtls.RequestExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AEAD_AES_128_GCM,
		},
		FlightInterval: 50 * time.Millisecond,
	}

	conn, err := dtls.Client(scannerDemux, serverAddr, scannerCfg)
	if err != nil {
		t.Fatalf("dtls.Client constructor failed: %v", err)
	}
	defer conn.Close()

	if hErr := conn.Handshake(); hErr != nil {
		t.Fatalf("active probe handshake failed: %v", hErr)
	}

	state, ok := conn.ConnectionState()
	if !ok {
		t.Fatalf("failed to retrieve DTLS connection state")
	}

	if state.CipherSuiteID != dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
		t.Errorf("unexpected cipher suite: %v", state.CipherSuiteID)
	}

	t.Logf("SUCCESS: Active probe scanner completed 100%% authentic DTLS 1.2 handshake against ServerPacketConn!")
}

func TestDTLSClientHelloOmitsSNIAndRelayALPN(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen UDP: %v", err)
	}
	defer serverUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer serverConn.Close()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("failed to listen client UDP: %v", err)
	}
	defer clientUDP.Close()

	var capturedMu sync.Mutex
	var clientHellos [][]byte
	recClient := &recordingPacketConn{
		PacketConn: clientUDP,
		onWrite: func(b []byte, _ net.Addr) {
			if isDTLSPacket(b) && len(b) >= dtlsRecordHeaderLen+12 && b[0] == dtlsContentTypeHandshake && b[dtlsRecordHeaderLen] == dtlsHandshakeClientHello {
				pkt := make([]byte, len(b))
				copy(pkt, b)
				capturedMu.Lock()
				clientHellos = append(clientHellos, pkt)
				capturedMu.Unlock()
			}
		},
	}

	clientConn := WrapClientPacketConn(recClient)
	defer clientConn.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				_, _, _ = clientConn.ReadFrom(buf)
			}
		}
	}()

	gotData := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				n, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					out := make([]byte, n)
					copy(out, buf[:n])
					gotData <- out
					return
				}
			}
		}
	}()

	if _, err := clientConn.WriteTo([]byte("p2p-no-sni-check"), serverAddr); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	select {
	case <-gotData:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for data exchange")
	}

	capturedMu.Lock()
	defer capturedMu.Unlock()
	if len(clientHellos) == 0 {
		t.Fatalf("expected at least one DTLS ClientHello")
	}
	for _, raw := range clientHellos {
		var ch handshake.MessageClientHello
		if err := ch.Unmarshal(raw[dtlsRecordHeaderLen+12:]); err != nil {
			t.Fatalf("failed to unmarshal ClientHello: %v", err)
		}
		for _, ext := range ch.Extensions {
			if sni, ok := ext.(*extension.ServerName); ok {
				t.Fatalf("expected NO server_name extension in P2P WebRTC ClientHello, got %q", sni.ServerName)
			}
			if alpn, ok := ext.(*extension.ALPN); ok {
				for _, proto := range alpn.ProtocolNameList {
					if proto == "turn.relay" || proto == "stun.turn" {
						t.Fatalf("unexpected relay ALPN %q", proto)
					}
				}
			}
		}

		ciphers, greaseCiphers, greaseGroups, hasSNI, alpnList, _, extTypes := parseWireClientHello(raw[dtlsRecordHeaderLen+12:])
		if hasSNI {
			t.Fatalf("wire parser found unexpected SNI extension in P2P WebRTC ClientHello")
		}
		if len(alpnList) > 0 {
			t.Fatalf("Chrome P2P DTLS-SRTP ClientHello should omit ALPN, got %v", alpnList)
		}
		if len(ciphers) < 12 || len(greaseCiphers) == 0 || len(greaseGroups) == 0 {
			t.Fatalf("expected BoringSSL profile with >=12 ciphers and GREASE cipher/group, got ciphers=%d greaseCiphers=%d greaseGroups=%d", len(ciphers), len(greaseCiphers), len(greaseGroups))
		}
		greaseExts := 0
		for _, et := range extTypes {
			if isGREASEValue(et) {
				greaseExts++
			}
		}
		if greaseExts == 0 {
			t.Fatalf("expected at least one RFC 8701 GREASE TLS extension on the wire")
		}
	}
}

func TestVP8ContinuationSlicesDecodeRoundTrip(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientUDP.Close()

	serverConn := WrapServerPacketConn(serverUDP)
	defer serverConn.Close()
	clientConn := WrapClientPacketConn(clientUDP)
	defer clientConn.Close()

	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
	clientAddr := clientUDP.LocalAddr().(*net.UDPAddr)

	// Handshake + establish session mode via initial client ping
	srvInbox := make(chan []byte, 8)
	cliInbox := make(chan []byte, 8)
	stopCh := make(chan struct{})
	defer close(stopCh)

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
					cp := make([]byte, n)
					copy(cp, buf[:n])
					srvInbox <- cp
				}
			}
		}
	}()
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
					cp := make([]byte, n)
					copy(cp, buf[:n])
					cliInbox <- cp
				}
			}
		}
	}()

	initPing := []byte("init-session")
	if _, err := clientConn.WriteTo(initPing, serverAddr); err != nil {
		t.Fatalf("init write: %v", err)
	}
	select {
	case <-srvInbox:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for initial ping")
	}

	type videoSlicer interface {
		WriteToVideoSlice(p []byte, addr net.Addr, marker bool, sameTS bool) (int, error)
	}

	// Test Client -> Server multi-slice VP8 (S=1 then S=0 continuation, including <250B final tail slice)
	cSlicer := clientConn.(videoSlicer)
	cSlice1 := bytes.Repeat([]byte{0x41}, 500)
	cSlice2 := bytes.Repeat([]byte{0x42}, 500)
	cSlice3 := bytes.Repeat([]byte{0x43}, 180)
	_, _ = cSlicer.WriteToVideoSlice(cSlice1, serverAddr, false, false)
	_, _ = cSlicer.WriteToVideoSlice(cSlice2, serverAddr, false, true)
	_, _ = cSlicer.WriteToVideoSlice(cSlice3, serverAddr, true, true)

	for i, want := range [][]byte{cSlice1, cSlice2, cSlice3} {
		select {
		case got := <-srvInbox:
			if !bytes.Equal(got, want) {
				t.Fatalf("server decode mismatch on client slice %d: got len=%d first=%x, want len=%d first=%x", i, len(got), got[:4], len(want), want[:4])
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for client slice %d", i)
		}
	}

	// Test Server -> Client multi-slice VP8 (S=1 then S=0 continuation)
	sSlicer := serverConn.(videoSlicer)
	sSlice1 := bytes.Repeat([]byte{0x51}, 700)
	sSlice2 := bytes.Repeat([]byte{0x52}, 420)
	_, _ = sSlicer.WriteToVideoSlice(sSlice1, clientAddr, false, false)
	_, _ = sSlicer.WriteToVideoSlice(sSlice2, clientAddr, true, true)

	for i, want := range [][]byte{sSlice1, sSlice2} {
		select {
		case got := <-cliInbox:
			if !bytes.Equal(got, want) {
				t.Fatalf("client decode mismatch on server slice %d: got len=%d, want len=%d", i, len(got), len(want))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for server slice %d", i)
		}
	}
}

func TestVideoFramePacing30FPSWindow(t *testing.T) {
	var key [16]byte
	var salt [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(salt[:])
	txCtx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext tx: %v", err)
	}
	rxCtx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext rx: %v", err)
	}

	var media rtpMediaState
	media.rotate()
	t0 := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)

	pkt1 := make([]byte, 1200)
	pkt2 := make([]byte, 1200)
	pkt3 := make([]byte, 1200)
	out1 := make([]byte, 2048)
	out2 := make([]byte, 2048)
	out3 := make([]byte, 2048)

	// Burst packet 1 & 2 separated by 0.5ms -> MUST share identical 90kHz frame TS
	n1 := wrapMediaRTPWithCipher(out1, pkt1, &media, t0, false, false, nil, txCtx)
	n2 := wrapMediaRTPWithCipher(out2, pkt2, &media, t0.Add(500*time.Microsecond), false, false, nil, txCtx)
	// Next frame at +33.333ms -> MUST advance videoTS by 3000 ticks & synchronize abs-send-time
	n3 := wrapMediaRTPWithCipher(out3, pkt3, &media, t0.Add(33333333*time.Nanosecond), false, false, nil, txCtx)
	if n1 == 0 || n2 == 0 || n3 == 0 {
		t.Fatalf("unexpected 0 wrapped bytes")
	}

	ts1 := binary.BigEndian.Uint32(out1[4:8])
	ts2 := binary.BigEndian.Uint32(out2[4:8])
	ts3 := binary.BigEndian.Uint32(out3[4:8])
	if ts1 != ts2 {
		t.Fatalf("burst packets 0.5ms apart should share videoTS: ts1=%d ts2=%d", ts1, ts2)
	}
	if ts3-ts1 != 3000 {
		t.Fatalf("frame after 33.333ms should advance videoTS by 3000, got %d", ts3-ts1)
	}

	abs1 := (uint32(out1[20]) << 16) | (uint32(out1[21]) << 8) | uint32(out1[22])
	abs3 := (uint32(out3[20]) << 16) | (uint32(out3[21]) << 8) | uint32(out3[22])
	absDiff := (abs3 - abs1) & 0x00FFFFFF
	// 33.333ms in 2^-18s units = 8738 ticks
	if absDiff < 8736 || absDiff > 8740 {
		t.Fatalf("RFC 5450 abs-send-time diff after 33.333ms = %d ticks (expected ~8738)", absDiff)
	}

	// Verify auto-paced continuation slice (n2) decrypts and strips its 0x80 VP8 descriptor cleanly
	decoded := make([]byte, 2048)
	dLen, _, _, ok := unwrapRTPPacketWithMetaCiphers(decoded, out2[:n2], rxCtx, nil, 0, 0)
	if !ok || dLen != len(pkt2) || !bytes.Equal(decoded[:dLen], pkt2) {
		t.Fatalf("failed to unwrap auto-paced VP8 continuation packet: ok=%t len=%d want=%d", ok, dLen, len(pkt2))
	}
}

func TestLiveContinuousOpusKeepaliveStream(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientUDP.Close()

	var mu sync.Mutex
	var wireOpusTS []uint32
	recClient := &recordingPacketConn{
		PacketConn: clientUDP,
		onWrite: func(b []byte, _ net.Addr) {
			if len(b) >= 24 && b[0] >= 0x80 && b[0] <= 0xBF && (b[1]&0x7F) == PayloadTypeOpus {
				ts := binary.BigEndian.Uint32(b[4:8])
				mu.Lock()
				wireOpusTS = append(wireOpusTS, ts)
				mu.Unlock()
			}
		},
	}

	serverConn := WrapServerPacketConn(serverUDP)
	defer serverConn.Close()
	clientConn := WrapClientPacketConn(recClient)
	defer clientConn.Close()

	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)

	stopCh := make(chan struct{})
	defer close(stopCh)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				_, _, _ = clientConn.ReadFrom(buf)
			}
		}
	}()

	srvPayloads := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				n, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					srvPayloads <- pkt
				}
			}
		}
	}()

	// Send one video-sized packet; keepaliveWorker must emit continuous ~20ms Opus frames on the wire
	videoData := bytes.Repeat([]byte{0x7A}, 400)
	if _, err := clientConn.WriteTo(videoData, serverAddr); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}

	// Confirm the data packet arrived
	select {
	case got := <-srvPayloads:
		if !bytes.Equal(got, videoData) {
			t.Fatalf("video payload mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for initial video payload")
	}

	// Let live 20ms keepaliveWorker run for ~95ms with zero manual writes
	time.Sleep(95 * time.Millisecond)

	// Confirm zero empty keepalive payloads leaked to ServerPacketConn.ReadFrom
	select {
	case extra := <-srvPayloads:
		t.Fatalf("keepalive Opus frames must be silently stripped, not delivered to ReadFrom (got %d bytes)", len(extra))
	default:
	}

	mu.Lock()
	count := len(wireOpusTS)
	tsCopy := append([]uint32(nil), wireOpusTS...)
	mu.Unlock()

	if count < 3 {
		t.Fatalf("expected at least 3 automatic ~20ms Opus keepalive frames in 95ms, got %d", count)
	}
	for i := 1; i < len(tsCopy); i++ {
		if tsCopy[i]-tsCopy[i-1] != 960 {
			t.Fatalf("live Opus keepalive TS step %d = %d ticks (expected 960)", i, tsCopy[i]-tsCopy[i-1])
		}
	}
}

func TestOpusKeepaliveNoSawtoothOrPaddingSpam(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientUDP.Close()

	type opusWireSample struct {
		size int
		pad  bool
		vad  bool
		lvl  int
	}
	var mu sync.Mutex
	recording := false
	var samples []opusWireSample

	recClient := &recordingPacketConn{
		PacketConn: clientUDP,
		onWrite: func(b []byte, _ net.Addr) {
			if len(b) >= 24 && b[0] >= 0x80 && b[0] <= 0xBF && (b[1]&0x7F) == PayloadTypeOpus {
				mu.Lock()
				if recording {
					samples = append(samples, opusWireSample{
						size: len(b),
						pad:  (b[0] & rtpFlagPadding) != 0,
						vad:  (b[17] & 0x80) != 0,
						lvl:  -int(b[17] & 0x7F),
					})
				}
				mu.Unlock()
			}
		},
	}

	serverConn := WrapServerPacketConn(serverUDP).(webrtcTracePeer)
	defer serverConn.Close()
	clientConn := WrapClientPacketConn(recClient).(webrtcTracePeer)
	defer clientConn.Close()

	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
	stopCh := make(chan struct{})
	defer close(stopCh)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				_, _, _ = clientConn.ReadFrom(buf)
			}
		}
	}()

	srvPayloads := make(chan []byte, 32)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					srvPayloads <- pkt
				}
			}
		}
	}()

	initPkt := []byte("opus-stats-handshake-init")
	if _, err := clientConn.WriteTo(initPkt, serverAddr); err != nil {
		t.Fatalf("handshake WriteTo failed: %v", err)
	}
	select {
	case got := <-srvPayloads:
		if !bytes.Equal(got, initPkt) {
			t.Fatalf("handshake payload mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for handshake payload")
	}

	mu.Lock()
	recording = true
	mu.Unlock()

	for i := 0; i < 90; i++ {
		if err := clientConn.SendOpusKeepalive(serverAddr); err != nil {
			t.Fatalf("SendOpusKeepalive %d failed: %v", i, err)
		}
	}

	select {
	case leaked := <-srvPayloads:
		t.Fatalf("Opus keepalive leaked %d bytes into ReadFrom", len(leaked))
	default:
	}

	mu.Lock()
	gotSamples := append([]opusWireSample(nil), samples...)
	mu.Unlock()

	if len(gotSamples) < 90 {
		t.Fatalf("expected >=90 recorded Opus samples, got %d", len(gotSamples))
	}

	padCount := 0
	plusOneSawtooth := 0
	minusOneLvlSawtooth := 0
	distinctSizes := make(map[int]bool)
	everyFifthSilence := 0

	for i, s := range gotSamples {
		distinctSizes[s.size] = true
		if s.pad {
			padCount++
		}
		if i > 0 {
			if s.size-gotSamples[i-1].size == 1 {
				plusOneSawtooth++
			}
			if s.lvl-gotSamples[i-1].lvl == -1 {
				minusOneLvlSawtooth++
			}
		}
		if i%5 == 4 && !s.vad {
			everyFifthSilence++
		}
	}

	if padCount > len(gotSamples)/10 {
		t.Fatalf("excessive RFC 3550 padding on Opus keepalives: %d/%d", padCount, len(gotSamples))
	}
	if len(distinctSizes) < 6 {
		t.Fatalf("expected VBR size diversity (>=6 distinct sizes), got %d", len(distinctSizes))
	}
	if plusOneSawtooth > len(gotSamples)/3 {
		t.Fatalf("detected +1B Opus size sawtooth pattern (%d/%d steps)", plusOneSawtooth, len(gotSamples)-1)
	}
	if minusOneLvlSawtooth > len(gotSamples)/2 {
		t.Fatalf("detected -1 dBov audio-level sawtooth (%d/%d steps)", minusOneLvlSawtooth, len(gotSamples)-1)
	}
	if everyFifthSilence == len(gotSamples)/5 && len(gotSamples) >= 20 {
		t.Fatalf("VAD still appears periodic on every 5th packet")
	}
}

func TestCompoundSRTCPRFC7714Section9RoundTrip(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientUDP.Close()

	type capturedSRTCP struct {
		raw     []byte
		fromCli bool
	}
	var mu sync.Mutex
	var wireSRTCP []capturedSRTCP
	var firstCliTCC uint16
	captureSRTCP := func(b []byte, fromCli bool) {
		if len(b) >= 28 && b[0] >= 0x80 && b[0] <= 0xBF {
			if b[1] == PayloadTypeRTCPSR || b[1] == PayloadTypeRTCPRR || b[1] == PayloadTypeRTCPRTPFB {
				cp := make([]byte, len(b))
				copy(cp, b)
				mu.Lock()
				wireSRTCP = append(wireSRTCP, capturedSRTCP{raw: cp, fromCli: fromCli})
				mu.Unlock()
			} else if fromCli {
				if tcc, ok := extractWireTCC(b); ok {
					mu.Lock()
					if firstCliTCC == 0 {
						firstCliTCC = tcc
					}
					mu.Unlock()
				}
			}
		}
	}

	recServer := &recordingPacketConn{PacketConn: serverUDP, onWrite: func(b []byte, _ net.Addr) { captureSRTCP(b, false) }}
	recClient := &recordingPacketConn{PacketConn: clientUDP, onWrite: func(b []byte, _ net.Addr) { captureSRTCP(b, true) }}

	var srtcpKeysMu sync.RWMutex
	var cliSRTCPTx, srvSRTCPTx *srtpContext

	serverConn := WrapServerPacketConn(recServer).(webrtcTracePeer)
	defer serverConn.Close()
	if sc, ok := serverConn.(*ServerPacketConn); ok {
		sc.onKeys = func(_ string, tx, _ *srtpContext) {
			srtcpKeysMu.Lock()
			srvSRTCPTx = tx
			srtcpKeysMu.Unlock()
		}
	}
	clientConn := WrapClientPacketConn(recClient).(webrtcTracePeer)
	defer clientConn.Close()
	if cc, ok := clientConn.(*ClientPacketConn); ok {
		cc.onKeys = func(_ string, tx, _ *srtpContext) {
			srtcpKeysMu.Lock()
			cliSRTCPTx = tx
			srtcpKeysMu.Unlock()
		}
	}

	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
	stopCh := make(chan struct{})
	defer close(stopCh)

	cliPayloads := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, _, rErr := clientConn.ReadFrom(buf)
				if rErr == nil {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					cliPayloads <- pkt
				}
			}
		}
	}()

	srvPayloads := make(chan []byte, 16)
	srvPeerCh := make(chan net.Addr, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, addr, rErr := serverConn.ReadFrom(buf)
				if rErr == nil {
					pkt := make([]byte, n)
					copy(pkt, buf[:n])
					select {
					case srvPeerCh <- addr:
					default:
					}
					srvPayloads <- pkt
				}
			}
		}
	}()

	// Establish bidirectional audio + video media state so per-SSRC counters & report blocks separate cleanly
	ping := []byte("client-to-server-audio-init")
	if _, err := clientConn.WriteTo(ping, serverAddr); err != nil {
		t.Fatalf("client WriteTo failed: %v", err)
	}
	var clientAddrOnServer net.Addr
	select {
	case clientAddrOnServer = <-srvPeerCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for client address")
	}
	<-srvPayloads

	pong := []byte("server-to-client-audio-init")
	if _, err := serverConn.WriteTo(pong, clientAddrOnServer); err != nil {
		t.Fatalf("server WriteTo failed: %v", err)
	}
	select {
	case <-cliPayloads:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for server pong")
	}

	// Send exactly 2 video packets (400B each -> 403B with 3B VP8 descriptor = 806 octets per side)
	vidPayload := bytes.Repeat([]byte{0x44}, 400)
	for i := 0; i < 2; i++ {
		if _, err := clientConn.WriteTo(vidPayload, serverAddr); err != nil {
			t.Fatalf("client video WriteTo %d failed: %v", i, err)
		}
		<-srvPayloads
		if _, err := serverConn.WriteTo(vidPayload, clientAddrOnServer); err != nil {
			t.Fatalf("server video WriteTo %d failed: %v", i, err)
		}
		<-cliPayloads
	}

	// Emit Video Compound SR+SDES+TWCC, Audio SR+SDES, then new RTP + Reduced-Size TWCC
	if err := clientConn.SendRTCPCompound(serverAddr, true); err != nil {
		t.Fatalf("client SendRTCPCompound failed: %v", err)
	}
	if err := serverConn.SendRTCPCompound(clientAddrOnServer, true); err != nil {
		t.Fatalf("server SendRTCPCompound failed: %v", err)
	}
	if err := clientConn.SendAudioRTCPCompound(serverAddr); err != nil {
		t.Fatalf("client SendAudioRTCPCompound failed: %v", err)
	}
	if err := serverConn.SendAudioRTCPCompound(clientAddrOnServer); err != nil {
		t.Fatalf("server SendAudioRTCPCompound failed: %v", err)
	}

	// Generate fresh TWCC samples after SR drained the first batch, then send standalone TWCC
	if _, err := clientConn.WriteTo(ping, serverAddr); err != nil {
		t.Fatalf("client post-SR write failed: %v", err)
	}
	<-srvPayloads
	if _, err := serverConn.WriteTo(pong, clientAddrOnServer); err != nil {
		t.Fatalf("server post-SR write failed: %v", err)
	}
	<-cliPayloads

	if err := clientConn.SendTWCCFeedback(serverAddr); err != nil {
		t.Fatalf("client SendTWCCFeedback failed: %v", err)
	}
	if err := serverConn.SendTWCCFeedback(clientAddrOnServer); err != nil {
		t.Fatalf("server SendTWCCFeedback failed: %v", err)
	}

	time.Sleep(40 * time.Millisecond)

	select {
	case b := <-srvPayloads:
		t.Fatalf("SRTCP leaked into server ReadFrom (%d bytes)", len(b))
	case b := <-cliPayloads:
		t.Fatalf("SRTCP leaked into client ReadFrom (%d bytes)", len(b))
	default:
	}

	mu.Lock()
	gotFirstTCC := firstCliTCC
	captured := append([]capturedSRTCP(nil), wireSRTCP...)
	mu.Unlock()
	if gotFirstTCC != 1 {
		t.Fatalf("expected Chrome libwebrtc initial Transport-CC to equal 1, got %d", gotFirstTCC)
	}
	if len(captured) < 6 {
		t.Fatalf("expected >=6 bidirectional Compound + Reduced-Size SRTCP packets, got %d", len(captured))
	}

	srtcpKeysMu.RLock()
	cliVerCtx, srvVerCtx := cliSRTCPTx, srvSRTCPTx
	srtcpKeysMu.RUnlock()

	var videoSRCount, audioSRCount, standaloneTWCCCount int
	for idx, capItem := range captured {
		raw := capItem.raw
		dirCtx := srvVerCtx
		if capItem.fromCli {
			dirCtx = cliVerCtx
		}
		compound, srtcpIdx, eFlag, ok := decryptSRTCPCompoundWithCiphers(raw, dirCtx, nil, 0, 0)
		if !ok {
			t.Fatalf("packet %d: decryptSRTCPCompound failed RFC 7714 Section 9.2 verification", idx)
		}
		if !eFlag {
			t.Fatalf("packet %d: expected E-flag=true in trailing 4-byte ESRTCP word", idx)
		}
		trailingWord := binary.BigEndian.Uint32(raw[len(raw)-4:])
		if trailingWord != (0x80000000 | srtcpIdx) {
			t.Fatalf("packet %d: RFC 7714 Section 9.2 ESRTCP trailer must be at end [len-4:len], got 0x%08x vs expected 0x%08x",
				idx, trailingWord, 0x80000000|srtcpIdx)
		}

		if raw[1] == PayloadTypeRTCPRTPFB {
			if (compound[0]&0x1F) != 15 || len(compound) < 24 {
				t.Fatalf("packet %d: invalid Reduced-Size TWCC FMT=%d len=%d", idx, compound[0]&0x1F, len(compound))
			}
			standaloneTWCCCount++
			continue
		}

		if raw[1] != PayloadTypeRTCPSR || len(compound) < 80 {
			t.Fatalf("packet %d: unexpected SRTCP PT=%d len=%d", idx, raw[1], len(compound))
		}
		srWords := int(binary.BigEndian.Uint16(compound[2:4]))
		sdesOff := (srWords + 1) * 4
		if sdesOff+28 > len(compound) || compound[sdesOff+1] != PayloadTypeRTCPSDES {
			t.Fatalf("packet %d: missing SDES(PT=202) after SR at offset %d", idx, sdesOff)
		}
		txPkts := binary.BigEndian.Uint32(compound[20:24])
		txOcts := binary.BigEndian.Uint32(compound[24:28])
		sdesWords := int(binary.BigEndian.Uint16(compound[sdesOff+2 : sdesOff+4]))
		twccOff := sdesOff + (sdesWords+1)*4
		if twccOff < len(compound) {
			if twccOff+24 > len(compound) || compound[twccOff+1] != PayloadTypeRTCPRTPFB || (compound[twccOff]&0x1F) != 15 {
				t.Fatalf("packet %d: expected RTPFB TWCC(PT=205, FMT=15) after SDES at offset %d", idx, twccOff)
			}
			// Video SR+SDES+TWCC was emitted right after 2 video packets (2 * 403B = 806 octets, separate from audio!)
			if txPkts != 2 || txOcts != 806 {
				t.Fatalf("packet %d: Video SR counter polluted by audio! got TxPkts=%d TxOctets=%d (expected 2, 806)", idx, txPkts, txOcts)
			}
			videoSRCount++
		} else {
			if txPkts == 0 || txOcts >= 806 {
				t.Fatalf("packet %d: Audio SR counter polluted by video! got TxPkts=%d TxOctets=%d", idx, txPkts, txOcts)
			}
			audioSRCount++
		}
	}

	if videoSRCount < 2 || audioSRCount < 2 || standaloneTWCCCount < 2 {
		t.Fatalf("expected >=2 each of Video SR, Audio SR, Standalone TWCC, got vid=%d aud=%d twcc=%d",
			videoSRCount, audioSRCount, standaloneTWCCCount)
	}
}

type droppingPacketConn struct {
	net.PacketConn
	shouldDrop func([]byte) bool
}

func (d *droppingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if d.shouldDrop != nil && d.shouldDrop(p) {
		return len(p), nil
	}
	return d.PacketConn.WriteTo(p, addr)
}

type testServerConn interface {
	net.PacketConn
	SendRTCPCompound(addr net.Addr, includeFeedback bool) error
	SendVideoKeepalive(addr net.Addr) error
}

func unwrapServerConnPtr(c net.PacketConn) *ServerPacketConn {
	switch s := c.(type) {
	case *ServerPacketConn:
		return s
	case *ServerPacketConnUDP:
		return s.ServerPacketConn
	default:
		return nil
	}
}

func unwrapClientConnPtr(c net.PacketConn) *ClientPacketConn {
	switch cl := c.(type) {
	case *ClientPacketConn:
		return cl
	case *ClientPacketConnUDP:
		return cl.ClientPacketConn
	default:
		return nil
	}
}

func warmupWebRTCPair(t *testing.T, clientConn net.PacketConn, serverConn net.PacketConn, serverAddr net.Addr, pingPayload, ackPayload []byte) net.Addr {
	t.Helper()
	type srvRes struct {
		addr net.Addr
		err  error
	}
	srvCh := make(chan srvRes, 1)
	cliCh := make(chan error, 1)

	go func() {
		buf := make([]byte, 2048)
		_ = serverConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, cAddr, err := serverConn.ReadFrom(buf)
		if err != nil {
			srvCh <- srvRes{err: err}
			return
		}
		if !bytes.Equal(buf[:n], pingPayload) {
			srvCh <- srvRes{err: fmt.Errorf("unexpected server warmup payload %q", buf[:n])}
			return
		}
		srvCh <- srvRes{addr: cAddr}
	}()

	go func() {
		buf := make([]byte, 2048)
		_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := clientConn.ReadFrom(buf)
		if err != nil {
			cliCh <- err
			return
		}
		if !bytes.Equal(buf[:n], ackPayload) {
			cliCh <- fmt.Errorf("unexpected client warmup ack %q", buf[:n])
			return
		}
		cliCh <- nil
	}()

	if _, err := clientConn.WriteTo(pingPayload, serverAddr); err != nil {
		t.Fatalf("warmup client WriteTo(%q) failed: %v", pingPayload, err)
	}
	res := <-srvCh
	if res.err != nil {
		t.Fatalf("warmup server ReadFrom failed: %v", res.err)
	}
	if _, err := serverConn.WriteTo(ackPayload, res.addr); err != nil {
		t.Fatalf("warmup server WriteTo(%q) failed: %v", ackPayload, err)
	}
	if err := <-cliCh; err != nil {
		t.Fatalf("warmup client ReadFrom failed: %v", err)
	}
	_ = serverConn.SetReadDeadline(time.Time{})
	_ = clientConn.SetReadDeadline(time.Time{})
	return res.addr
}

var testSTUNSecret = DeriveSTUNSecret("test-webrtc-secret")

func startWebRTCTestPair(t *testing.T, clk *virtualClock, disableAutoKeepalive bool, dropClientWrite func([]byte) bool, onClientWrite, onServerWrite func([]byte, net.Addr)) (*ClientPacketConn, *ServerPacketConn, net.Addr, net.Addr) {
	t.Helper()
	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = serverUDP.Close()
		t.Fatalf("listen client udp: %v", err)
	}

	var srvWire net.PacketConn = serverUDP
	if onServerWrite != nil {
		srvWire = &recordingPacketConn{PacketConn: serverUDP, onWrite: onServerWrite}
	}
	var cliWire net.PacketConn = clientUDP
	if dropClientWrite != nil {
		cliWire = &droppingPacketConn{PacketConn: cliWire, shouldDrop: dropClientWrite}
	}
	if onClientWrite != nil {
		cliWire = &recordingPacketConn{PacketConn: cliWire, onWrite: onClientWrite}
	}

	serverConn := unwrapServerConnPtr(wrapServerPacketConnCustom(srvWire, ServerConfig{
		STUNSecrets: []string{testSTUNSecret},
	}, clk.Now, disableAutoKeepalive))
	clientConn := unwrapClientConnPtr(wrapClientPacketConnCustom(cliWire, ClientConfig{
		STUNSecret: testSTUNSecret,
	}, clk.Now, disableAutoKeepalive))
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	return clientConn, serverConn, clientUDP.LocalAddr(), serverUDP.LocalAddr()
}

func TestLiveIdleBackgroundVideoKeepaliveStream(t *testing.T) {
	clk := newVirtualClock(time.Unix(1775000100, 0))

	var mu sync.Mutex
	var cliVideoKeepalives [][]byte
	var srvVideoKeepalives [][]byte

	recordVideo := func(dst *[][]byte) func([]byte, net.Addr) {
		return func(p []byte, _ net.Addr) {
			if len(p) >= 12 && (p[0]&0xC0) == 0x80 && (p[1]&0x7F) == 96 {
				cp := make([]byte, len(p))
				copy(cp, p)
				mu.Lock()
				*dst = append(*dst, cp)
				mu.Unlock()
			}
		}
	}

	clientConn, serverConn, _, serverAddr := startWebRTCTestPair(
		t, clk, false, nil,
		recordVideo(&cliVideoKeepalives),
		recordVideo(&srvVideoKeepalives),
	)

	var rxMu sync.Mutex
	var srvPayloads [][]byte
	var cliPayloads [][]byte
	var srvAddrMu sync.Mutex
	var seenClientAddr net.Addr
	stopReaders := false
	isStopped := func() bool {
		rxMu.Lock()
		defer rxMu.Unlock()
		return stopReaders
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for !isStopped() {
			_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			n, addr, err := serverConn.ReadFrom(buf)
			if err != nil {
				continue
			}
			srvAddrMu.Lock()
			if seenClientAddr == nil && addr != nil {
				seenClientAddr = addr
			}
			srvAddrMu.Unlock()
			cp := make([]byte, n)
			copy(cp, buf[:n])
			rxMu.Lock()
			srvPayloads = append(srvPayloads, cp)
			rxMu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for !isStopped() {
			_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			n, _, err := clientConn.ReadFrom(buf)
			if err != nil {
				continue
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			rxMu.Lock()
			cliPayloads = append(cliPayloads, cp)
			rxMu.Unlock()
		}
	}()

	stop := func() {
		rxMu.Lock()
		stopReaders = true
		rxMu.Unlock()
		wg.Wait()
	}
	defer stop()

	// Warmup via small Opus (<250B) traffic so no VP8 data packets ever touch the wire.
	if _, err := clientConn.WriteTo([]byte("idle-ping"), serverAddr); err != nil {
		t.Fatalf("client WriteTo failed: %v", err)
	}

	var cAddr net.Addr
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srvAddrMu.Lock()
		cAddr = seenClientAddr
		srvAddrMu.Unlock()
		rxMu.Lock()
		gotSrv := len(srvPayloads)
		rxMu.Unlock()
		if cAddr != nil && gotSrv >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cAddr == nil {
		t.Fatal("server never received initial warmup packet")
	}

	if _, err := serverConn.WriteTo([]byte("idle-pong"), cAddr); err != nil {
		t.Fatalf("server WriteTo failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rxMu.Lock()
		gotCli := len(cliPayloads)
		rxMu.Unlock()
		if gotCli >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Pause phase: delayed initial background VP8 keepalive should appear automatically on both directions.
	clk.Advance(500 * time.Millisecond)
	deadline = time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		cn, sn := len(cliVideoKeepalives), len(srvVideoKeepalives)
		mu.Unlock()
		if cn >= 1 && sn >= 1 {
			break
		}
		clk.Advance(150 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
	}

	mu.Lock()
	pauseCliCount := len(cliVideoKeepalives)
	pauseSrvCount := len(srvVideoKeepalives)
	mu.Unlock()
	if pauseCliCount == 0 || pauseSrvCount == 0 {
		t.Fatalf("expected automatic pause-phase VP8 keepalives on both directions, got cli=%d srv=%d", pauseCliCount, pauseSrvCount)
	}

	// Idle phase (>2500ms after last payload): confirm static background VP8 frames continue automatically.
	clk.Advance(3200 * time.Millisecond)
	clk.Advance(1700 * time.Millisecond)
	deadline = time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		cn, sn := len(cliVideoKeepalives), len(srvVideoKeepalives)
		mu.Unlock()
		if cn > pauseCliCount && sn > pauseSrvCount {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	mu.Lock()
	idleCliCount := len(cliVideoKeepalives)
	idleSrvCount := len(srvVideoKeepalives)
	mu.Unlock()
	if idleCliCount <= pauseCliCount || idleSrvCount <= pauseSrvCount {
		t.Fatalf("expected continued automatic idle VP8 keepalives, pause=(%d,%d) afterIdle=(%d,%d)",
			pauseCliCount, pauseSrvCount, idleCliCount, idleSrvCount)
	}

	// Explicit SendVideoKeepalive calls in both directions.
	if err := clientConn.SendVideoKeepalive(serverAddr); err != nil {
		t.Fatalf("client SendVideoKeepalive failed: %v", err)
	}
	if err := serverConn.SendVideoKeepalive(cAddr); err != nil {
		t.Fatalf("server SendVideoKeepalive failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	mu.Lock()
	if len(cliVideoKeepalives) <= idleCliCount || len(srvVideoKeepalives) <= idleSrvCount {
		mu.Unlock()
		t.Fatalf("explicit SendVideoKeepalive did not emit PT=96 frames: cli=%d->%d srv=%d->%d",
			idleCliCount, len(cliVideoKeepalives), idleSrvCount, len(srvVideoKeepalives))
	}
	cliCaptured := append([][]byte(nil), cliVideoKeepalives...)
	srvCaptured := append([][]byte(nil), srvVideoKeepalives...)
	mu.Unlock()

	cliPair := clientConn.srtp.Load()
	srvPair := serverConn.getOrCreateSession(cAddr.String()).srtp.Load()
	if cliPair == nil || cliPair.tx == nil || srvPair == nil || srvPair.tx == nil {
		t.Fatal("missing established DTLS-SRTP keys for keepalive decrypt verification")
	}

	cliRxCheck := &srtpContext{cipher: cliPair.tx.cipher, rxState: make(map[uint32]*srtpRXStream)}
	srvRxCheck := &srtpContext{cipher: srvPair.tx.cipher, rxState: make(map[uint32]*srtpRXStream)}
	decBuf := make([]byte, 2048)
	for i, wire := range cliCaptured {
		pktCopy := make([]byte, len(wire))
		copy(pktCopy, wire)
		decLen, _, _, ok := unwrapRTPPacketWithMetaCiphers(decBuf, pktCopy, cliRxCheck, nil, 0, 0)
		if !ok || decLen != 0 {
			t.Fatalf("captured client background VP8 keepalive #%d failed clean 0-byte decrypt: ok=%v decLen=%d", i, ok, decLen)
		}
	}
	for i, wire := range srvCaptured {
		pktCopy := make([]byte, len(wire))
		copy(pktCopy, wire)
		decLen, _, _, ok := unwrapRTPPacketWithMetaCiphers(decBuf, pktCopy, srvRxCheck, nil, 0, 0)
		if !ok || decLen != 0 {
			t.Fatalf("captured server background VP8 keepalive #%d failed clean 0-byte decrypt: ok=%v decLen=%d", i, ok, decLen)
		}
	}

	stop()
	rxMu.Lock()
	defer rxMu.Unlock()
	if len(srvPayloads) != 1 || string(srvPayloads[0]) != "idle-ping" {
		t.Fatalf("unexpected/leaked payloads at server ReadFrom: count=%d first=%q", len(srvPayloads), srvPayloads)
	}
	if len(cliPayloads) != 1 || string(cliPayloads[0]) != "idle-pong" {
		t.Fatalf("unexpected/leaked payloads at client ReadFrom: count=%d first=%q", len(cliPayloads), cliPayloads)
	}
}

func TestHighThroughputVP8FrameBoundariesAndLossReporting(t *testing.T) {
	clk := newVirtualClock(time.Unix(1775000200, 0))

	var mu sync.Mutex
	recordBurstVP8 := false
	var burstVP8Packets [][]byte
	dropMode := false
	dropSawCount := 0
	var serverSRPackets [][]byte

	dropFilter := func(p []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if !dropMode {
			return false
		}
		if len(p) >= 12 && (p[0]&0xC0) == 0x80 && (p[1]&0x7F) == 96 {
			dropSawCount++
			return dropSawCount == 3 || dropSawCount == 4
		}
		return false
	}

	onCliWrite := func(p []byte, _ net.Addr) {
		if len(p) < 12 {
			return
		}
		pt := p[1] & 0x7F
		mu.Lock()
		defer mu.Unlock()
		if recordBurstVP8 && (p[0]&0xC0) == 0x80 && pt == 96 {
			cp := make([]byte, len(p))
			copy(cp, p)
			burstVP8Packets = append(burstVP8Packets, cp)
		}
	}

	onSrvWrite := func(p []byte, _ net.Addr) {
		if len(p) >= 28 && p[1] == 200 {
			cp := make([]byte, len(p))
			copy(cp, p)
			mu.Lock()
			serverSRPackets = append(serverSRPackets, cp)
			mu.Unlock()
		}
	}

	clientConn, serverConn, _, serverAddr := startWebRTCTestPair(t, clk, true, dropFilter, onCliWrite, onSrvWrite)

	// Handshake warmup via small ping/pong
	cAddr := warmupWebRTCPair(t, clientConn, serverConn, serverAddr, []byte("ht-init"), []byte("ht-ack"))
	readBuf := make([]byte, 2048)

	clk.Advance(60 * time.Millisecond)

	// 1. Send 25 back-to-back 1200B (>= 1150B) packets and check VP8 frame closures + timestamps
	mu.Lock()
	recordBurstVP8 = true
	mu.Unlock()

	const burstCount = 45
	sentPayloads := make([][]byte, burstCount)
	for i := 0; i < burstCount; i++ {
		pl := make([]byte, 1200)
		pl[0] = byte(i + 1)
		pl[1199] = byte(250 - i)
		sentPayloads[i] = pl
		if _, err := clientConn.WriteTo(pl, serverAddr); err != nil {
			t.Fatalf("burst WriteTo #%d failed: %v", i, err)
		}
		clk.Advance(2 * time.Millisecond)
	}

	for i := 0; i < burstCount; i++ {
		_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, _, rErr := serverConn.ReadFrom(readBuf)
		if rErr != nil {
			t.Fatalf("server ReadFrom burst #%d failed: %v", i, rErr)
		}
		if !bytes.Equal(readBuf[:rn], sentPayloads[i]) {
			t.Fatalf("burst payload #%d mismatch: got len=%d first=%d want first=%d", i, rn, readBuf[0], sentPayloads[i][0])
		}
	}

	mu.Lock()
	recordBurstVP8 = false
	burstCaptured := append([][]byte(nil), burstVP8Packets...)
	mu.Unlock()

	if len(burstCaptured) < burstCount {
		t.Fatalf("expected at least %d VP8 packets in burst, got %d", burstCount, len(burstCaptured))
	}

	markerCount := 0
	runSlices := 0
	maxFrameSlices := 0
	hasPrevClosedTS := false
	var prevClosedTS uint32
	for idx, pkt := range burstCaptured {
		runSlices++
		if runSlices > maxFrameSlices {
			maxFrameSlices = runSlices
		}
		marker := (pkt[1] & 0x80) != 0
		ts := binary.BigEndian.Uint32(pkt[4:8])
		if marker {
			markerCount++
			if hasPrevClosedTS {
				delta := int32(ts - prevClosedTS)
				if delta < 0 {
					t.Fatalf("burst VP8 packet #%d RTP timestamp regressed: prev=%d cur=%d", idx, prevClosedTS, ts)
				}
				if delta < 900 {
					t.Fatalf("burst VP8 packet #%d microframe spam detected: TS delta=%d ticks (want >= 900 ticks)", idx, delta)
				}
			}
			prevClosedTS = ts
			hasPrevClosedTS = true
			runSlices = 0
		}
	}
	if markerCount < 2 || markerCount > 5 {
		t.Fatalf("expected realistic 2..5 closed VP8 frames across %d 1200B slices over ~90ms (~25-55 fps), got markerCount=%d", burstCount, markerCount)
	}
	if maxFrameSlices > 60 {
		t.Fatalf("VP8 frame stayed open too long without Marker=true: maxFrameSlices=%d (limit 60)", maxFrameSlices)
	}

	// 1b. Rapid sub-MTU burst (<1ms spacing, 400B each) must coalesce onto ~30fps frame instead of 1-packet frames
	clk.Advance(35 * time.Millisecond)
	mu.Lock()
	burstVP8Packets = nil
	recordBurstVP8 = true
	mu.Unlock()

	const subBurstCount = 12
	subPayloads := make([][]byte, subBurstCount)
	for i := 0; i < subBurstCount; i++ {
		pl := make([]byte, 400)
		pl[0] = byte(0x60 + i)
		pl[399] = byte(0xF0 - i)
		subPayloads[i] = pl
		if _, err := clientConn.WriteTo(pl, serverAddr); err != nil {
			t.Fatalf("sub-MTU burst WriteTo #%d failed: %v", i, err)
		}
		clk.Advance(500 * time.Microsecond)
	}
	for i := 0; i < subBurstCount; i++ {
		_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, _, rErr := serverConn.ReadFrom(readBuf)
		if rErr != nil {
			t.Fatalf("server ReadFrom sub-MTU burst #%d failed: %v", i, rErr)
		}
		if !bytes.Equal(readBuf[:rn], subPayloads[i]) {
			t.Fatalf("sub-MTU burst payload #%d mismatch", i)
		}
	}

	mu.Lock()
	recordBurstVP8 = false
	subCaptured := append([][]byte(nil), burstVP8Packets...)
	mu.Unlock()

	if len(subCaptured) < subBurstCount {
		t.Fatalf("expected at least %d VP8 packets in sub-MTU burst, got %d", subBurstCount, len(subCaptured))
	}
	subMarkers := 0
	distinctSubTS := make(map[uint32]bool)
	for _, pkt := range subCaptured {
		if (pkt[1] & 0x80) != 0 {
			subMarkers++
		}
		distinctSubTS[binary.BigEndian.Uint32(pkt[4:8])] = true
	}
	if subMarkers > 2 || len(distinctSubTS) > 2 {
		t.Fatalf("rapid sub-MTU burst fractured into microframes: markers=%d distinctTS=%d", subMarkers, len(distinctSubTS))
	}

	// 2. Induce 2 dropped VP8 packets on client -> server and verify non-zero RFC 3550 loss in SR
	mu.Lock()
	dropMode = true
	dropSawCount = 0
	mu.Unlock()

	for i := 0; i < 10; i++ {
		pl := make([]byte, 300)
		pl[0] = byte(0xA0 + i)
		if _, err := clientConn.WriteTo(pl, serverAddr); err != nil {
			t.Fatalf("loss-test WriteTo #%d failed: %v", i, err)
		}
		clk.Advance(5 * time.Millisecond)
	}

	receivedLossTrain := 0
	for receivedLossTrain < 8 {
		_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, _, rErr := serverConn.ReadFrom(readBuf)
		if rErr != nil {
			t.Fatalf("expected 8 delivered loss-train packets, failed at #%d: %v", receivedLossTrain, rErr)
		}
		if rn == 300 {
			receivedLossTrain++
		}
	}

	mu.Lock()
	dropMode = false
	serverSRPackets = nil
	mu.Unlock()

	if err := serverConn.SendRTCPCompound(cAddr, false); err != nil {
		t.Fatalf("server SendRTCPCompound failed: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	mu.Lock()
	var srWire []byte
	if len(serverSRPackets) > 0 {
		srWire = serverSRPackets[len(serverSRPackets)-1]
	}
	mu.Unlock()
	if len(srWire) == 0 {
		t.Fatal("expected Compound SRTCP SR packet from server")
	}

	srvSessPair := serverConn.getOrCreateSession(cAddr.String()).srtp.Load()
	if srvSessPair == nil || srvSessPair.tx == nil {
		t.Fatal("expected established server SRTP TX keys")
	}
	srPlain, _, _, ok := decryptSRTCPCompoundWithCiphers(srWire, srvSessPair.tx, nil, 0, 0)
	if !ok || len(srPlain) < 52 {
		t.Fatalf("failed to decrypt server Compound SRTCP SR with ReportBlock: ok=%v len=%d", ok, len(srPlain))
	}
	if rc := srPlain[0] & 0x1F; rc != 1 {
		t.Fatalf("expected ReportCount=1 in server SR after peer RTP, got RC=%d", rc)
	}
	fractionLost := srPlain[32]
	cumLost := (uint32(srPlain[33]) << 16) | (uint32(srPlain[34]) << 8) | uint32(srPlain[35])
	if fractionLost == 0 || cumLost < 2 {
		t.Fatalf("expected non-zero RFC 3550 loss report after dropping 2 packets, got fractionLost=%d cumLost=%d", fractionLost, cumLost)
	}

	// 3. Rapidly deliver 40 packets server -> client and verify maybeDynamicTWCC triggers automatically
	clk3 := newVirtualClock(time.Unix(1775000250, 0))
	var twccMu sync.Mutex
	var autoTWCCCaptured [][]byte
	c3, s3, _, s3Addr := startWebRTCTestPair(t, clk3, false, nil, func(p []byte, _ net.Addr) {
		if len(p) >= 12 && p[1] == 205 && (p[0]&0x1F) == 15 {
			cp := make([]byte, len(p))
			copy(cp, p)
			twccMu.Lock()
			autoTWCCCaptured = append(autoTWCCCaptured, cp)
			twccMu.Unlock()
		}
	}, nil)

	c3Addr := warmupWebRTCPair(t, c3, s3, s3Addr, []byte("twcc-init"), []byte("twcc-ack"))

	// Advance +60ms: past 40ms dynamic TWCC cooldown, well before 180..320ms periodic TWCC timer.
	clk3.Advance(60 * time.Millisecond)
	twccMu.Lock()
	autoTWCCCaptured = nil
	twccMu.Unlock()

	for i := 0; i < 40; i++ {
		pl := make([]byte, 300)
		pl[0] = byte(i)
		if _, err := s3.WriteTo(pl, c3Addr); err != nil {
			t.Fatalf("rapid server WriteTo #%d failed: %v", i, err)
		}
	}
	for i := 0; i < 40; i++ {
		_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, _, rErr := c3.ReadFrom(readBuf)
		if rErr != nil || rn != 300 {
			t.Fatalf("client ReadFrom rapid #%d failed: rn=%d err=%v", i, rn, rErr)
		}
	}

	twccMu.Lock()
	twccCaptured := append([][]byte(nil), autoTWCCCaptured...)
	twccMu.Unlock()
	if len(twccCaptured) == 0 {
		t.Fatal("expected automatic maybeDynamicTWCC emission during >=36-packet rapid burst")
	}
	c3Pair := c3.srtp.Load()
	if c3Pair == nil || c3Pair.tx == nil {
		t.Fatal("expected established c3 SRTP TX keys")
	}
	if twccPlain, _, _, ok := decryptSRTCPCompoundWithCiphers(twccCaptured[0], c3Pair.tx, nil, 0, 0); !ok || len(twccPlain) < 20 || twccPlain[1] != 205 {
		t.Fatalf("dynamic TWCC packet failed SRTCP decrypt/header check: ok=%v len=%d", ok, len(twccPlain))
	}
}

func TestPeriodicSTUNConsentFreshnessCheck(t *testing.T) {
	clk := newVirtualClock(time.Unix(1775000300, 0))

	type capturedSTUN struct {
		msg  *stun.Message
		user string
	}
	var mu sync.Mutex
	var cliSTUNReqs []capturedSTUN
	var srvSTUNResps []*stun.Message

	onCliWrite := func(p []byte, _ net.Addr) {
		if len(p) >= 20 && stun.IsMessage(p) {
			cp := make([]byte, len(p))
			copy(cp, p)
			msg := new(stun.Message)
			msg.Raw = cp
			if msg.Decode() == nil && msg.Type == stun.BindingRequest {
				var u stun.Username
				user := ""
				if u.GetFrom(msg) == nil {
					user = string(u)
				}
				mu.Lock()
				cliSTUNReqs = append(cliSTUNReqs, capturedSTUN{msg: msg, user: user})
				mu.Unlock()
			}
		}
	}
	onSrvWrite := func(p []byte, _ net.Addr) {
		if len(p) >= 20 && stun.IsMessage(p) {
			cp := make([]byte, len(p))
			copy(cp, p)
			msg := new(stun.Message)
			msg.Raw = cp
			if msg.Decode() == nil && msg.Type == stun.BindingSuccess {
				mu.Lock()
				srvSTUNResps = append(srvSTUNResps, msg)
				mu.Unlock()
			}
		}
	}

	clientConn, serverConn, _, serverAddr := startWebRTCTestPair(t, clk, false, nil, onCliWrite, onSrvWrite)

	warmupWebRTCPair(t, clientConn, serverConn, serverAddr, []byte("consent-init"), []byte("consent-ack"))
	buf := make([]byte, 2048)

	u0 := clientConn.getICEUsername()
	if u0 == "" {
		t.Fatal("expected non-empty initial ICE username")
	}

	mu.Lock()
	initReqs := len(cliSTUNReqs)
	initResps := len(srvSTUNResps)
	mu.Unlock()
	if initReqs < 1 || cliSTUNReqs[0].user != u0 {
		t.Fatalf("expected initial STUN BindingRequest with username %q, got len=%d", u0, initReqs)
	}

	// Keep ServerPacketConn.ReadFrom running so incoming periodic STUN BindingRequests are answered live.
	var srvPumpMu sync.Mutex
	srvPumpStop := false
	srvLeaked := 0
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		sBuf := make([]byte, 2048)
		for {
			srvPumpMu.Lock()
			done := srvPumpStop
			srvPumpMu.Unlock()
			if done {
				return
			}
			_ = serverConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			rn, _, rErr := serverConn.ReadFrom(sBuf)
			if rErr == nil {
				srvPumpMu.Lock()
				srvLeaked += rn
				srvPumpMu.Unlock()
			}
		}
	}()
	stopSrvPump := func() {
		srvPumpMu.Lock()
		srvPumpStop = true
		srvPumpMu.Unlock()
		srvWG.Wait()
	}
	defer stopSrvPump()

	// Advance clock past active 4.2..6.8s RFC 7675 consent timer and drain server BindingSuccess via client ReadFrom.
	clk.Advance(7 * time.Second)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		if rn, _, rErr := clientConn.ReadFrom(buf); rErr == nil {
			t.Fatalf("STUN consent response leaked %d bytes into client ReadFrom", rn)
		}
		mu.Lock()
		reqs, resps := len(cliSTUNReqs), len(srvSTUNResps)
		mu.Unlock()
		if reqs > initReqs && resps > initResps {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	mu.Lock()
	if len(cliSTUNReqs) <= initReqs || len(srvSTUNResps) <= initResps {
		mu.Unlock()
		t.Fatalf("periodic STUN consent check did not complete: reqs %d->%d resps %d->%d",
			initReqs, len(cliSTUNReqs), initResps, len(srvSTUNResps))
	}
	consentReq := cliSTUNReqs[len(cliSTUNReqs)-1]
	consentResp := srvSTUNResps[len(srvSTUNResps)-1]
	mu.Unlock()

	if consentReq.user != u0 {
		t.Fatalf("expected periodic consent STUN request to reuse session username %q, got %q", u0, consentReq.user)
	}
	integrity := stun.NewShortTermIntegrity(testSTUNSecret)
	if err := integrity.Check(consentReq.msg); err != nil {
		t.Fatalf("periodic consent STUN request integrity invalid: %v", err)
	}
	if err := stun.Fingerprint.Check(consentReq.msg); err != nil {
		t.Fatalf("periodic consent STUN request fingerprint invalid: %v", err)
	}
	if consentResp.TransactionID != consentReq.msg.TransactionID {
		t.Fatalf("server BindingSuccess TxID mismatch with consent request")
	}
	if err := integrity.Check(consentResp); err != nil {
		t.Fatalf("server BindingSuccess integrity invalid: %v", err)
	}
	var xorAddr stun.XORMappedAddress
	if err := xorAddr.GetFrom(consentResp); err != nil {
		t.Fatalf("server BindingSuccess missing XORMappedAddress: %v", err)
	}

	// RotateSession must rotate iceUsername and emit subsequent STUN checks with the new username.
	clientConn.RotateSession()
	u1 := clientConn.getICEUsername()
	if u1 == "" || u1 == u0 {
		t.Fatalf("expected RotateSession to generate a fresh ICE username, got u0=%q u1=%q", u0, u1)
	}

	mu.Lock()
	preRotateReqs := len(cliSTUNReqs)
	preRotateResps := len(srvSTUNResps)
	mu.Unlock()

	if err := clientConn.SendSTUNConsentCheck(serverAddr); err != nil {
		t.Fatalf("explicit SendSTUNConsentCheck after RotateSession failed: %v", err)
	}

	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		_ = clientConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		if rn, _, rErr := clientConn.ReadFrom(buf); rErr == nil {
			t.Fatalf("post-rotate STUN consent response leaked %d bytes into client ReadFrom", rn)
		}
		mu.Lock()
		reqs, resps := len(cliSTUNReqs), len(srvSTUNResps)
		mu.Unlock()
		if reqs > preRotateReqs && resps > preRotateResps {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	mu.Lock()
	if len(cliSTUNReqs) <= preRotateReqs || len(srvSTUNResps) <= preRotateResps {
		mu.Unlock()
		t.Fatalf("post-rotate STUN consent check failed: reqs %d->%d resps %d->%d",
			preRotateReqs, len(cliSTUNReqs), preRotateResps, len(srvSTUNResps))
	}
	rotatedReq := cliSTUNReqs[len(cliSTUNReqs)-1]
	rotatedResp := srvSTUNResps[len(srvSTUNResps)-1]
	mu.Unlock()

	if rotatedReq.user != u1 {
		t.Fatalf("expected post-rotate STUN check to use rotated username %q, got %q", u1, rotatedReq.user)
	}
	if rotatedResp.TransactionID != rotatedReq.msg.TransactionID {
		t.Fatalf("post-rotate server BindingSuccess TxID mismatch")
	}

	stopSrvPump()
	srvPumpMu.Lock()
	leaked := srvLeaked
	srvPumpMu.Unlock()
	if leaked != 0 {
		t.Fatalf("STUN consent checks/keepalives leaked %d bytes into server ReadFrom", leaked)
	}
}

func TestThirdAuditorWireHardeningAndTelemetry(t *testing.T) {
	clk := newVirtualClock(time.Unix(1778500000, 123456000))

	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	var mu sync.Mutex
	var cliHelloRnd, srvHelloRnd []byte
	var cliVP8Abs, srvVP8Abs []uint32
	var srvSR []byte
	var rtpWithPadding int

	inspectWire := func(b []byte, fromCli bool) {
		mu.Lock()
		defer mu.Unlock()

		if isDTLSPacket(b) && len(b) >= dtlsRecordHeaderLen+12 && b[0] == dtlsContentTypeHandshake {
			for pos := 0; pos+dtlsRecordHeaderLen <= len(b); {
				ct := b[pos]
				epoch := binary.BigEndian.Uint16(b[pos+3 : pos+5])
				recLen := int(binary.BigEndian.Uint16(b[pos+11 : pos+13]))
				pos += dtlsRecordHeaderLen
				if pos+recLen > len(b) {
					break
				}
				recBody := b[pos : pos+recLen]
				pos += recLen
				if ct != dtlsContentTypeHandshake || epoch != 0 {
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
					if fragOff == 0 && len(body) >= 34 {
						if hsType == dtlsHandshakeClientHello && len(cliHelloRnd) == 0 {
							cliHelloRnd = append([]byte(nil), body[2:34]...)
						} else if hsType == dtlsHandshakeServerHello && len(srvHelloRnd) == 0 {
							srvHelloRnd = append([]byte(nil), body[2:34]...)
						}
					}
				}
			}
			return
		}

		if len(b) >= 28 && b[0] >= 0x80 && b[0] <= 0xBF {
			if b[1] == PayloadTypeRTCPSR || b[1] == PayloadTypeRTCPRR || b[1] == PayloadTypeRTCPRTPFB {
				if !fromCli && b[1] == PayloadTypeRTCPSR {
					srvSR = append([]byte(nil), b...)
				}
				return
			}
			pt := b[1] & 0x7F
			if pt == PayloadTypeOpus || pt == PayloadTypeVP8Video {
				if (b[0] & rtpFlagPadding) != 0 {
					rtpWithPadding++
				}
				if pt == PayloadTypeVP8Video && (b[0]&rtpFlagExtension) != 0 && len(b) >= 28 && binary.BigEndian.Uint16(b[12:14]) == rtpExtProfileOneByte {
					absTS := (uint32(b[20]) << 16) | (uint32(b[21]) << 8) | uint32(b[22])
					if fromCli {
						cliVP8Abs = append(cliVP8Abs, absTS)
					} else {
						srvVP8Abs = append(srvVP8Abs, absTS)
					}
				}
			}
		}
	}

	stagedCli := &stagedWireConn{
		PacketConn: clientUDP,
		onDirect: func(b []byte, _ net.Addr) {
			inspectWire(b, true)
		},
	}
	recSrv := &recordingPacketConn{
		PacketConn: serverUDP,
		onWrite: func(b []byte, _ net.Addr) {
			inspectWire(b, false)
		},
	}

	var auditKeysMu sync.RWMutex
	var auditSrvTx *srtpContext

	serverRaw := wrapServerPacketConnCustom(recSrv, ServerConfig{}, clk.Now, true)
	if sc := unwrapServerConnPtr(serverRaw); sc != nil {
		sc.onKeys = func(_ string, tx, _ *srtpContext) {
			auditKeysMu.Lock()
			auditSrvTx = tx
			auditKeysMu.Unlock()
		}
	}
	serverConn := serverRaw.(webrtcTracePeer)
	defer serverConn.Close()
	clientConn := wrapClientPacketConnCustom(stagedCli, ClientConfig{}, clk.Now, true).(webrtcTracePeer)
	defer clientConn.Close()

	srvRx := make(chan []byte, 32)
	cliRx := make(chan []byte, 32)
	srvPeerCh := make(chan net.Addr, 4)
	stopCh := make(chan struct{})
	defer close(stopCh)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, addr, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					p := make([]byte, n)
					copy(p, buf[:n])
					select {
					case srvPeerCh <- addr:
					default:
					}
					srvRx <- p
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				n, _, rErr := clientConn.ReadFrom(buf)
				if rErr == nil && n > 0 {
					p := make([]byte, n)
					copy(p, buf[:n])
					cliRx <- p
				}
			}
		}
	}()

	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
	if _, err := clientConn.WriteTo([]byte("init-ping"), serverAddr); err != nil {
		t.Fatalf("client init WriteTo failed: %v", err)
	}
	var clientAddrOnServer net.Addr
	select {
	case clientAddrOnServer = <-srvPeerCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for client DTLS/media on server")
	}
	select {
	case <-srvRx:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for initial client payload")
	}

	// Verify DTLS ClientRandom & ServerRandom omitted gmt_unix_time.
	mu.Lock()
	gotCliRnd := append([]byte(nil), cliHelloRnd...)
	gotSrvRnd := append([]byte(nil), srvHelloRnd...)
	mu.Unlock()
	if len(gotCliRnd) != 32 || len(gotSrvRnd) != 32 {
		t.Fatalf("expected 32-byte DTLS randoms, got cli=%d srv=%d", len(gotCliRnd), len(gotSrvRnd))
	}
	nowUnix := time.Now().Unix()
	clkUnix := clk.Now().Unix()
	for label, rnd := range map[string][]byte{"ClientRandom": gotCliRnd, "ServerRandom": gotSrvRnd} {
		prefix := int64(binary.BigEndian.Uint32(rnd[:4]))
		if diffNow := nowUnix - prefix; diffNow >= -3600 && diffNow <= 3600 {
			t.Fatalf("%s appears to contain wall gmt_unix_time prefix 0x%08x (now=0x%08x)", label, uint32(prefix), uint32(nowUnix))
		}
		if diffClk := clkUnix - prefix; diffClk >= -3600 && diffClk <= 3600 {
			t.Fatalf("%s appears to contain virtual clock gmt_unix_time prefix 0x%08x", label, uint32(prefix))
		}
	}

	// Verify independent per-peer abs-send-time clock phases and unpadded media packets.
	largeVP8 := bytes.Repeat([]byte{0x44}, 420)
	var phaseOK bool
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := clientConn.WriteTo(largeVP8, serverAddr); err != nil {
			t.Fatalf("client VP8 WriteTo failed: %v", err)
		}
		select {
		case <-srvRx:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for client VP8")
		}
		clk.Advance(1 * time.Millisecond)
		if _, err := serverConn.WriteTo(largeVP8, clientAddrOnServer); err != nil {
			t.Fatalf("server VP8 WriteTo failed: %v", err)
		}
		select {
		case <-cliRx:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for server VP8")
		}

		mu.Lock()
		ca := cliVP8Abs[len(cliVP8Abs)-1]
		sa := srvVP8Abs[len(srvVP8Abs)-1]
		mu.Unlock()
		rawDiff := int64((ca - sa) & 0x00FFFFFF)
		if rawDiff > (1 << 23) {
			rawDiff -= 1 << 24
		}
		// Remove the intentional 1ms send delta (~262 ticks) and require >= 5ms independent skew.
		absDiffTicks := rawDiff + 262
		if absDiffTicks < 0 {
			absDiffTicks = -absDiffTicks
		}
		if absDiffTicks > 1300 {
			phaseOK = true
			break
		}
		clientConn.(*ClientPacketConn).RotateSession()
	}
	if !phaseOK {
		t.Fatalf("expected client and server abs-send-time NTP phases to be independent")
	}

	// Stage client VP8 deliveries with simulated transit jitter so server computes real RFC 3550 A.8 jitter.
	stagedCli.mu.Lock()
	stagedCli.staging = true
	stagedCli.mu.Unlock()

	oneWayDelays := []time.Duration{
		6 * time.Millisecond,
		26 * time.Millisecond,
		7 * time.Millisecond,
		29 * time.Millisecond,
		5 * time.Millisecond,
		25 * time.Millisecond,
	}
	for i, flight := range oneWayDelays {
		clk.Advance(33 * time.Millisecond)
		if _, err := clientConn.WriteTo(largeVP8, serverAddr); err != nil {
			t.Fatalf("jitter VP8 WriteTo %d failed: %v", i, err)
		}
		staged := stagedCli.popStaged()
		clk.Advance(flight)
		for _, sp := range staged {
			inspectWire(sp.data, true)
			if _, err := clientUDP.WriteTo(sp.data, sp.addr); err != nil {
				t.Fatalf("flush staged VP8 %d failed: %v", i, err)
			}
		}
		select {
		case <-srvRx:
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for jittered VP8 packet %d", i)
		}
	}

	stagedCli.mu.Lock()
	stagedCli.staging = false
	stagedCli.mu.Unlock()

	// Also confirm Opus audio keepalives and payloads never carry P=true on the wire.
	clk.Advance(20 * time.Millisecond)
	if err := clientConn.SendOpusKeepalive(serverAddr); err != nil {
		t.Fatalf("client SendOpusKeepalive failed: %v", err)
	}
	if _, err := clientConn.WriteTo([]byte("opus-audio-sample"), serverAddr); err != nil {
		t.Fatalf("client audio WriteTo failed: %v", err)
	}
	select {
	case <-srvRx:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for audio sample")
	}

	// Wait briefly for server readLoop to finish recording last packet transit stats, then emit SR.
	time.Sleep(15 * time.Millisecond)
	if err := serverConn.SendRTCPCompound(clientAddrOnServer, false); err != nil {
		t.Fatalf("server SendRTCPCompound failed: %v", err)
	}

	var gotSR []byte
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		gotSR = append([]byte(nil), srvSR...)
		mu.Unlock()
		if len(gotSR) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(gotSR) == 0 {
		t.Fatalf("expected server SRTCP SR packet")
	}
	auditKeysMu.RLock()
	srvTxForAudit := auditSrvTx
	auditKeysMu.RUnlock()
	compound, _, _, ok := decryptSRTCPCompoundWithCiphers(gotSR, srvTxForAudit, nil, 0, 0)
	if !ok || len(compound) < 52 || compound[1] != PayloadTypeRTCPSR || (compound[0]&0x1F) < 1 {
		t.Fatalf("expected decrypted server SR with report block, ok=%t len=%d", ok, len(compound))
	}
	jitterTicks := binary.BigEndian.Uint32(compound[40:44])
	if jitterTicks < 200 {
		t.Fatalf("expected real RFC 3550 A.8 transit jitter >= 200 ticks (at 90kHz) under 20ms latency spikes, got %d", jitterTicks)
	}

	mu.Lock()
	padViolations := rtpWithPadding
	mu.Unlock()
	if padViolations != 0 {
		t.Fatalf("expected P=false on all live VP8/Opus media packets, got %d padded packets", padViolations)
	}
}

// ============================================================================
// Security & Architectural Hardening Tests (Locks #1 - #4)
// ============================================================================

func TestDTLSPerSessionEKMKeysUniqueAndRejectStatic(t *testing.T) {
	secret := DeriveSTUNSecret("session-ekm-pass")

	type keySnapshot struct {
		mu    sync.Mutex
		cliTx [32]byte
		cliRx [32]byte
		srvTx [32]byte
		srvRx [32]byte
		set   int
	}

	establishPair := func(tag string) (cliTxCtx *srtpContext, srvConn *ServerPacketConn, srvAddr net.Addr, snaps *keySnapshot) {
		serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("%s listen server: %v", tag, err)
		}
		clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			_ = serverUDP.Close()
			t.Fatalf("%s listen client: %v", tag, err)
		}

		srv := unwrapServerConnPtr(wrapServerPacketConnCustom(serverUDP, ServerConfig{
			Strict:      true,
			STUNSecrets: []string{secret},
		}, nil, true))
		cli := unwrapClientConnPtr(wrapClientPacketConnCustom(clientUDP, ClientConfig{
			STUNSecret: secret,
		}, nil, true))
		t.Cleanup(func() {
			_ = cli.Close()
			_ = srv.Close()
		})

		ks := &keySnapshot{}
		srv.onKeys = func(_ string, tx, rx *srtpContext) {
			ks.mu.Lock()
			ks.srvTx = tx.keyDigest
			ks.srvRx = rx.keyDigest
			ks.set++
			ks.mu.Unlock()
		}
		cli.onKeys = func(_ string, tx, rx *srtpContext) {
			ks.mu.Lock()
			ks.cliTx = tx.keyDigest
			ks.cliRx = rx.keyDigest
			cliTxCtx = tx
			ks.set++
			ks.mu.Unlock()
		}

		warmupWebRTCPair(t, cli, srv, serverUDP.LocalAddr(), []byte("ping-"+tag), []byte("pong-"+tag))
		return cliTxCtx, srv, serverUDP.LocalAddr(), ks
	}

	cli1Tx, srv1, srv1Addr, ks1 := establishPair("s1")
	cli2Tx, srv2, srv2Addr, ks2 := establishPair("s2")

	ks1.mu.Lock()
	c1Tx, c1Rx, s1Tx, s1Rx := ks1.cliTx, ks1.cliRx, ks1.srvTx, ks1.srvRx
	ks1.mu.Unlock()
	ks2.mu.Lock()
	c2Tx, c2Rx, s2Tx, s2Rx := ks2.cliTx, ks2.cliRx, ks2.srvTx, ks2.srvRx
	ks2.mu.Unlock()

	if c1Tx == ([32]byte{}) || c1Rx == ([32]byte{}) || c2Tx == ([32]byte{}) || c2Rx == ([32]byte{}) {
		t.Fatal("expected non-zero DTLS-SRTP key digests")
	}
	if c1Tx != s1Rx || s1Tx != c1Rx {
		t.Fatalf("session 1 directional key mismatch: cTx==sRx (%v), sTx==cRx (%v)", c1Tx == s1Rx, s1Tx == c1Rx)
	}
	if c2Tx != s2Rx || s2Tx != c2Rx {
		t.Fatalf("session 2 directional key mismatch: cTx==sRx (%v), sTx==cRx (%v)", c2Tx == s2Rx, s2Tx == c2Rx)
	}
	if c1Tx == c1Rx || c2Tx == c2Rx {
		t.Fatal("client->server and server->client SRTP keys must be independent")
	}
	if c1Tx == c2Tx || c1Rx == c2Rx {
		t.Fatal("two independent DTLS handshakes produced identical SRTP session keys")
	}

	// Verify static legacy key and Session-1 key cannot inject into Session-2 server
	staticCtx, err := newSRTPContext([]byte("AetheriaSRTPKey1"), []byte("AetheriaSalt"))
	if err != nil {
		t.Fatalf("newSRTPContext static: %v", err)
	}
	attackerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen attacker: %v", err)
	}
	defer attackerUDP.Close()

	// Even with valid STUN auth first, static/foreign SRTP packet must fail AEAD verification on srv2
	stReq, err := buildSTUNBindingRequest("atk:01", secret)
	if err != nil {
		t.Fatalf("buildSTUNBindingRequest: %v", err)
	}
	_, _ = attackerUDP.WriteTo(stReq, srv2Addr)

	var atkMedia rtpMediaState
	atkMedia.rotate()
	forgedStatic := make([]byte, 256)
	nStatic := wrapMediaRTPWithCipher(forgedStatic, []byte("forged-static"), &atkMedia, time.Now(), true, false, nil, staticCtx)
	_, _ = attackerUDP.WriteTo(forgedStatic[:nStatic], srv2Addr)

	forgedCross := make([]byte, 256)
	nCross := wrapMediaRTPWithCipher(forgedCross, []byte("forged-s1-to-s2"), &atkMedia, time.Now(), true, false, nil, cli1Tx)
	_, _ = attackerUDP.WriteTo(forgedCross[:nCross], srv2Addr)

	_ = srv2.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	buf := make([]byte, 2048)
	if rn, _, rErr := srv2.ReadFrom(buf); rErr == nil && rn > 0 {
		t.Fatalf("srv2 accepted forged/static-key SRTP packet (%d bytes)", rn)
	}

	// Symmetric check: Session-2 key must also fail AEAD verification on Session-1 server
	_, _ = attackerUDP.WriteTo(stReq, srv1Addr)
	forgedReverse := make([]byte, 256)
	nRev := wrapMediaRTPWithCipher(forgedReverse, []byte("forged-s2-to-s1"), &atkMedia, time.Now(), true, false, nil, cli2Tx)
	_, _ = attackerUDP.WriteTo(forgedReverse[:nRev], srv1Addr)

	_ = srv1.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if rn, _, rErr := srv1.ReadFrom(buf); rErr == nil && rn > 0 {
		t.Fatalf("srv1 accepted cross-session s2->s1 SRTP packet (%d bytes)", rn)
	}
}

func TestSRTPRollover48BitROCAndReplayProtection(t *testing.T) {
	var key [16]byte
	var salt [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(salt[:])

	txCtx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext tx: %v", err)
	}
	rxCtx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext rx: %v", err)
	}

	var media rtpMediaState
	media.rotate()
	// Position sequence counter right before 16-bit rollover (0xFFFF -> 0x0000 in ROC=1)
	atomic.StoreUint64(&media.videoExtSeq, 0xFFFD)

	now := time.Now()
	const count = 6
	wires := make([][]byte, count)
	plains := make([][]byte, count)
	seqs := make([]uint16, count)

	for i := 0; i < count; i++ {
		pl := make([]byte, 320)
		pl[0] = byte(0xA0 + i)
		pl[319] = byte(i * 17)
		plains[i] = pl

		out := make([]byte, 1024)
		wn := wrapMediaRTPWithCipher(out, pl, &media, now.Add(time.Duration(i)*35*time.Millisecond), false, false, nil, txCtx)
		if wn == 0 {
			t.Fatalf("wrapMediaRTPWithCipher[%d] returned 0", i)
		}
		wires[i] = out[:wn]
		seqs[i] = binary.BigEndian.Uint16(wires[i][2:4])
	}

	// Verify sequence numbers actually crossed 0xFFFF -> 0x0000
	sawRollover := false
	for i := 1; i < len(seqs); i++ {
		if seqs[i-1] == 0xFFFF && seqs[i] == 0x0000 {
			sawRollover = true
		}
	}
	if !sawRollover {
		t.Fatalf("expected 16-bit sequence wrap 0xFFFF -> 0x0000, got seqs=%v", seqs)
	}

	// Deliver in order except hold index 1 (seq 0xFFFF, ROC=0) for out-of-order late arrival AFTER seq=2 (ROC=1)
	dec := make([]byte, 1024)
	deliver := []int{0, 2, 3, 4, 5, 1}
	for _, idx := range deliver {
		dn, _, _, ok := unwrapRTPPacketWithMetaCiphers(dec, wires[idx], rxCtx, nil, 0, 0)
		if !ok || !bytes.Equal(dec[:dn], plains[idx]) {
			t.Fatalf("decrypt idx=%d (seq=%d) failed across ROC rollover: ok=%t len=%d", idx, seqs[idx], ok, dn)
		}
	}

	// Verify Replay Rejection for both ROC=0 trailing packet and ROC=1 rolled packet
	for _, replayIdx := range []int{1, 3, 5} {
		if dn, _, _, ok := unwrapRTPPacketWithMetaCiphers(dec, wires[replayIdx], rxCtx, nil, 0, 0); ok {
			t.Fatalf("replay of idx=%d (seq=%d, %dB) was accepted unexpectedly", replayIdx, seqs[replayIdx], dn)
		}
	}

	// Verify 1-bit tamper rejection
	tampered := append([]byte(nil), wires[4]...)
	tampered[len(tampered)-5] ^= 0x01
	if _, _, _, ok := unwrapRTPPacketWithMetaCiphers(dec, tampered, rxCtx, nil, 0, 0); ok {
		t.Fatal("1-bit tampered SRTP packet passed AEAD authentication")
	}
}

func TestSTUNAuthStateMachineStrictAnd401(t *testing.T) {
	realSecret := DeriveSTUNSecret("real-vault-key")
	wrongSecret := DeriveSTUNSecret("attacker-wrong-key")

	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer serverUDP.Close()

	serverRaw := WrapServerPacketConnWithConfig(serverUDP, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{realSecret},
	})
	defer serverRaw.Close()
	serverConn := unwrapServerConnPtr(serverRaw)
	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)

	// Drain ServerPacketConn in background
	stop := make(chan struct{})
	defer close(stop)
	srvGot := make(chan []byte, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				rn, _, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && rn > 0 {
					cp := make([]byte, rn)
					copy(cp, buf[:rn])
					srvGot <- cp
				}
			}
		}
	}()

	attackerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen attacker: %v", err)
	}
	defer attackerUDP.Close()

	// 1. Legacy "aetheria" secret and empty integrity MUST receive 401 and leave state == stateUnknown
	for _, badSecret := range []string{"aetheria", wrongSecret, ""} {
		req, bErr := buildSTUNBindingRequest("probe:ufrag", badSecret)
		if bErr != nil {
			t.Fatalf("buildSTUNBindingRequest: %v", bErr)
		}
		if _, wErr := attackerUDP.WriteTo(req, serverAddr); wErr != nil {
			t.Fatalf("attacker write STUN: %v", wErr)
		}

		respBuf := make([]byte, 512)
		_ = attackerUDP.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _, rErr := attackerUDP.ReadFrom(respBuf)
		if rErr == nil {
			t.Fatalf("expected blackhole silence (no 401 fingerprint oracle) for secret %q", badSecret)
		}

		sess := serverConn.getOrCreateSession(attackerUDP.LocalAddr().String())
		if st := atomic.LoadUint32(&sess.state); st != uint32(stateUnknown) {
			t.Fatalf("unauthenticated STUN (secret=%q) mutated session state to %d (must remain stateUnknown)", badSecret, st)
		}
	}

	// 2. Unauthenticated peer sending DTLS ClientHello MUST be dropped before allocating any dtlsSessionEntry
	dtlsClient := WrapClientPacketConnWithConfig(attackerUDP, ClientConfig{STUNSecret: wrongSecret})
	go func() {
		b := make([]byte, 1024)
		for {
			select {
			case <-stop:
				return
			default:
				_ = dtlsClient.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				_, _, _ = dtlsClient.ReadFrom(b)
			}
		}
	}()
	_, wrongErr := dtlsClient.WriteTo([]byte("should-fail-silent"), serverAddr)
	if wrongErr == nil {
		t.Fatal("expected WriteTo with wrong STUNSecret to fail, got nil error")
	}

	// 3. Matching DeriveSTUNSecret client succeeds and delivers payload
	goodUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen goodUDP: %v", err)
	}
	defer goodUDP.Close()
	goodClient := WrapClientPacketConnWithConfig(goodUDP, ClientConfig{STUNSecret: realSecret})
	defer goodClient.Close()
	go func() {
		b := make([]byte, 1024)
		for {
			select {
			case <-stop:
				return
			default:
				_ = goodClient.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				_, _, _ = goodClient.ReadFrom(b)
			}
		}
	}()

	want := []byte("authorized-stun-dtls-ok")
	if _, err := goodClient.WriteTo(want, serverAddr); err != nil {
		t.Fatalf("good client WriteTo failed: %v", err)
	}
	select {
	case got := <-srvGot:
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for authorized payload")
	}
}

func TestEphemeralDTLSCertRandomizedPerHandshake(t *testing.T) {
	der1, priv1 := getWebRTCCertificateDER()
	der2, priv2 := getWebRTCCertificateDER()
	if priv1 == nil || priv2 == nil || priv1.Equal(priv2) {
		t.Fatal("expected distinct non-nil ECDSA private keys per cert")
	}
	c1, err := x509.ParseCertificate(der1)
	if err != nil {
		t.Fatalf("parse cert1: %v", err)
	}
	c2, err := x509.ParseCertificate(der2)
	if err != nil {
		t.Fatalf("parse cert2: %v", err)
	}

	if c1.SerialNumber.Cmp(big.NewInt(1)) <= 0 || c2.SerialNumber.Cmp(big.NewInt(1)) <= 0 {
		t.Fatalf("expected randomized >1 serial numbers, got %v and %v", c1.SerialNumber, c2.SerialNumber)
	}
	if c1.SerialNumber.Cmp(c2.SerialNumber) == 0 {
		t.Fatalf("expected distinct serial numbers per call, got identical %v", c1.SerialNumber)
	}
	if c1.Subject.CommonName != "WebRTC" || c2.Subject.CommonName != "WebRTC" {
		t.Fatalf("expected Chrome-style CN=\"WebRTC\", got %q / %q", c1.Subject.CommonName, c2.Subject.CommonName)
	}
	if c1.KeyUsage != x509.KeyUsageDigitalSignature || c2.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("expected ECDSA-appropriate KeyUsageDigitalSignature only, got %v / %v", c1.KeyUsage, c2.KeyUsage)
	}
	if d1, d2 := c1.NotAfter.Sub(c1.NotBefore), c2.NotAfter.Sub(c2.NotBefore); d1 != 30*24*time.Hour || d2 != 30*24*time.Hour {
		t.Fatalf("expected Chrome 30-day cert lifetime, got %v / %v", d1, d2)
	}

	// getPionTLSCertificate caches the cert for 24h to prevent CPU exhaustion DoS attacks.
	pCert := getPionTLSCertificate()
	if len(pCert.Certificate) == 0 || pCert.PrivateKey == nil {
		t.Fatal("expected valid cached Pion DTLS certificate")
	}
}

func TestDTLSFailureFailClosedNoStaticFallback(t *testing.T) {
	// Listener that never responds to DTLS or STUN (simulates unreachable/non-DTLS UDP port)
	blackholeUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	defer blackholeUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientUDP.Close()

	var rtpSentCount atomic.Int32
	recCli := &recordingPacketConn{
		PacketConn: clientUDP,
		onWrite: func(b []byte, _ net.Addr) {
			if len(b) > 0 && b[0] >= 0x80 && b[0] <= 0xBF {
				rtpSentCount.Add(1)
			}
		},
	}

	cli := WrapClientPacketConnWithConfig(recCli, ClientConfig{
		STUNSecret: DeriveSTUNSecret("fail-closed-pass"),
	})
	defer cli.Close()

	// Cancel client context via Close() after 1800ms (> old 1500ms buggy fallback!) to prove
	// WriteTo does NOT fall back at 1500ms and transmits ZERO static-key RTP packets!
	done := make(chan error, 1)
	go func() {
		_, wErr := cli.WriteTo([]byte("must-never-send-under-static-key"), blackholeUDP.LocalAddr())
		done <- wErr
	}()

	time.Sleep(1800 * time.Millisecond)
	if sent := rtpSentCount.Load(); sent != 0 {
		t.Fatalf("client emitted %d RTP/SRTP packets without DTLS completion (static fallback regression!)", sent)
	}
	_ = cli.Close()

	select {
	case wErr := <-done:
		if wErr == nil {
			t.Fatal("expected WriteTo to fail closed when DTLS did not complete, got nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WriteTo did not unwind after ClientPacketConn.Close")
	}
	if sent := rtpSentCount.Load(); sent != 0 {
		t.Fatalf("expected 0 RTP packets emitted on failed handshake, got %d", sent)
	}
}

type mockUDPHopPacketConn struct {
	mu      sync.RWMutex
	socks   []*net.UDPConn
	curIdx  int
	epoch   atomic.Uint64
	hopCh   chan struct{}
	closed  atomic.Bool
	rxQueue chan mockHopRxPkt
	closeCh chan struct{}
	once    sync.Once
}

type mockHopRxPkt struct {
	data []byte
	addr net.Addr
}

func newMockUDPHopPacketConn(t *testing.T, count int) *mockUDPHopPacketConn {
	t.Helper()
	m := &mockUDPHopPacketConn{
		socks:   make([]*net.UDPConn, count),
		hopCh:   make(chan struct{}),
		rxQueue: make(chan mockHopRxPkt, 256),
		closeCh: make(chan struct{}),
	}
	for i := 0; i < count; i++ {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen hop sock %d: %v", i, err)
		}
		m.socks[i] = u
		go func(sock *net.UDPConn) {
			buf := make([]byte, 4096)
			for {
				n, a, err := sock.ReadFrom(buf)
				if err != nil {
					return
				}
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case m.rxQueue <- mockHopRxPkt{data: cp, addr: a}:
				case <-m.closeCh:
					return
				}
			}
		}(u)
	}
	return m
}

func (m *mockUDPHopPacketConn) HopState() (uint64, <-chan struct{}) {
	m.mu.RLock()
	ch := m.hopCh
	m.mu.RUnlock()
	return m.epoch.Load(), ch
}

func (m *mockUDPHopPacketConn) TriggerHop(nextIdx int) {
	m.mu.Lock()
	m.curIdx = nextIdx
	old := m.hopCh
	m.hopCh = make(chan struct{})
	m.epoch.Add(1)
	close(old)
	m.mu.Unlock()
}

func (m *mockUDPHopPacketConn) CurrentAddr() net.Addr {
	m.mu.RLock()
	s := m.socks[m.curIdx]
	m.mu.RUnlock()
	return s.LocalAddr()
}

func (m *mockUDPHopPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-m.rxQueue:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-m.closeCh:
		return 0, nil, net.ErrClosed
	}
}

func (m *mockUDPHopPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if m.closed.Load() {
		return 0, net.ErrClosed
	}
	m.mu.RLock()
	s := m.socks[m.curIdx]
	m.mu.RUnlock()
	return s.WriteTo(p, addr)
}

func (m *mockUDPHopPacketConn) Close() error {
	m.once.Do(func() {
		m.closed.Store(true)
		close(m.closeCh)
		for _, s := range m.socks {
			_ = s.Close()
		}
	})
	return nil
}

func (m *mockUDPHopPacketConn) LocalAddr() net.Addr { return m.CurrentAddr() }
func (m *mockUDPHopPacketConn) SetDeadline(t time.Time) error {
	return nil
}
func (m *mockUDPHopPacketConn) SetReadDeadline(t time.Time) error {
	return nil
}
func (m *mockUDPHopPacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func TestUDPHopStrictWebRTCHopTransition(t *testing.T) {
	secret := DeriveSTUNSecret("udphop-strict-credential")

	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer serverUDP.Close()

	// Wrap server UDP with holdable prevConn-simulation? Here we test real Wire -> ClientPacketConn!
	serverRaw := WrapServerPacketConnWithConfig(serverUDP, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer serverRaw.Close()
	serverConn := unwrapServerConnPtr(serverRaw)
	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)

	hopConn := newMockUDPHopPacketConn(t, 2)
	defer hopConn.Close()
	sock0Addr := hopConn.socks[0].LocalAddr().(*net.UDPAddr)

	clientRaw := wrapClientPacketConnCustom(hopConn, ClientConfig{
		STUNSecret: secret,
	}, nil, false)
	defer clientRaw.Close()
	clientConn := unwrapClientConnPtr(clientRaw)

	var keysMu sync.Mutex
	keyCount := 0
	clientConn.onKeys = func(_ string, tx, _ *srtpContext) {
		keysMu.Lock()
		keyCount++
		keysMu.Unlock()
	}

	stop := make(chan struct{})
	defer close(stop)
	type srvRxItem struct {
		data []byte
		addr net.Addr
	}
	srvInbox := make(chan srvRxItem, 16)
	cliInbox := make(chan []byte, 16)

	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
				_ = serverConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
				rn, a, rErr := serverConn.ReadFrom(buf)
				if rErr == nil && rn > 0 {
					cp := make([]byte, rn)
					copy(cp, buf[:rn])
					srvInbox <- srvRxItem{data: cp, addr: a}
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
				rn, _, rErr := clientConn.ReadFrom(buf)
				if rErr == nil && rn > 0 {
					cp := make([]byte, rn)
					copy(cp, buf[:rn])
					cliInbox <- cp
				} else if errors.Is(rErr, net.ErrClosed) {
					return
				}
			}
		}
	}()

	// Phase 1: Establish epoch 0 over socket 0
	msg0 := []byte("hop-epoch-0-payload")
	if _, err := clientConn.WriteTo(msg0, serverAddr); err != nil {
		t.Fatalf("epoch 0 WriteTo failed: %v", err)
	}
	var got0 srvRxItem
	select {
	case got0 = <-srvInbox:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for epoch 0 server ReadFrom")
	}
	if !bytes.Equal(got0.data, msg0) {
		t.Fatalf("epoch 0 payload mismatch: %q", got0.data)
	}

	// Build a delayed Epoch-0 server->client packet (using Epoch-0 server TX key BEFORE triggering hop)
	// and hold raw wire bytes so we can deliver them to socket 0 AFTER Epoch-1 keys install (`prevRx` check).
	sess0 := serverConn.getOrCreateSession(got0.addr.String())
	pair0 := sess0.srtp.Load()
	if pair0 == nil || pair0.tx == nil {
		t.Fatal("missing epoch 0 server srtp pair")
	}
	trailingWire := make([]byte, 512)
	trailingPlain := []byte("trailing-packet-from-prev-epoch")
	nTrail := wrapMediaRTPWithCipher(trailingWire, trailingPlain, &sess0.media, time.Now(), true, false, nil, pair0.tx)
	trailingWire = trailingWire[:nTrail]

	// Phase 2: Hop to socket 1 -> ClientPacketConn detects HopState immediately and migrates via STUN without DTLS re-handshake!
	hopConn.TriggerHop(1)
	time.Sleep(30 * time.Millisecond)

	msg1 := []byte("hop-epoch-1-payload-over-strict-server")
	if _, err := clientConn.WriteTo(msg1, serverAddr); err != nil {
		t.Fatalf("epoch 1 WriteTo failed: %v", err)
	}
	select {
	case got1 := <-srvInbox:
		if !bytes.Equal(got1.data, msg1) {
			t.Fatalf("epoch 1 payload mismatch: %q", got1.data)
		}
		if got1.addr.String() == got0.addr.String() {
			t.Fatalf("expected epoch 1 packet from new socket addr, still got %s", got1.addr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for epoch 1 server ReadFrom under strict: true")
	}

	keysMu.Lock()
	kc := keyCount
	keysMu.Unlock()
	if kc != 1 {
		t.Fatalf("expected DTLS-SRTP keys to be preserved across udphop without re-handshake: keyCount=%d", kc)
	}

	// Inject trailing Epoch-0 packet onto old socket 0 AFTER Epoch-1 keys are active -> prevRx decrypts it!
	injectorUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen injector: %v", err)
	}
	defer injectorUDP.Close()
	if _, err := injectorUDP.WriteTo(trailingWire, sock0Addr); err != nil {
		t.Fatalf("inject trailing epoch 0 packet: %v", err)
	}

	select {
	case gotTrail := <-cliInbox:
		if !bytes.Equal(gotTrail, trailingPlain) {
			t.Fatalf("trailing prevRx packet mismatch: %q", gotTrail)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client failed to decrypt trailing prevConn packet via prevRx window")
	}

	// Verify HMAC domain separation invariant sanity
	mac := hmac.New(sha256.New, []byte(stunSecretDomainLabel))
	mac.Write([]byte("udphop-strict-credential"))
	if wantSecret := fmt.Sprintf("%x", mac.Sum(nil)); wantSecret != secret {
		t.Fatalf("DeriveSTUNSecret mismatch: %s vs %s", secret, wantSecret)
	}
}

func extractAudioLevelExt(t *testing.T, pkt []byte) byte {
	t.Helper()
	if len(pkt) < rtpHeaderLen+4 || (pkt[0]&rtpFlagExtension) == 0 {
		t.Fatalf("packet missing RFC 5285 extension header")
	}
	extWords := int(binary.BigEndian.Uint16(pkt[rtpHeaderLen+2 : rtpHeaderLen+4]))
	extEnd := rtpHeaderLen + 4 + extWords*4
	if extEnd > len(pkt) {
		t.Fatalf("invalid extension bounds: %d > %d", extEnd, len(pkt))
	}
	for off := rtpHeaderLen + 4; off < extEnd; {
		b := pkt[off]
		if b == 0 {
			off++
			continue
		}
		if b == 0x0F {
			break
		}
		id := b >> 4
		valLen := int(b&0x0F) + 1
		if off+1+valLen > extEnd {
			break
		}
		if id == 1 {
			return pkt[off+1]
		}
		off += 1 + valLen
	}
	t.Fatalf("RFC 6464 audio-level extension ID=1 not found")
	return 0
}

func TestOpusVADEnergyCorrelationNoLargeSilence(t *testing.T) {
	var key [16]byte
	var salt [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(salt[:])
	tx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext: %v", err)
	}

	var media rtpMediaState
	media.rotate()
	now := time.Now()
	out := make([]byte, 1500)

	// Large payloads (>18B) must NEVER emit VAD=0, even across 120 transitions with intervening DTX.
	sizes := []int{20, 32, 60, 100, 145}
	for i := 0; i < 120; i++ {
		if i%5 == 0 {
			// Force silent state before sending a large payload to prove override works on the very frame.
			media.audioMu.Lock()
			media.speechActive = false
			media.speechFramesLeft = 8
			media.speechDBov = 62
			media.audioMu.Unlock()
		}
		sz := sizes[i%len(sizes)]
		pl := make([]byte, sz)
		n := wrapMediaRTPWithCipher(out, pl, &media, now.Add(time.Duration(i)*20*time.Millisecond), true, false, nil, tx)
		if n == 0 {
			t.Fatalf("wrapMediaRTPWithCipher[%d] returned 0", i)
		}
		lvl := extractAudioLevelExt(t, out[:n])
		if (lvl & 0x80) == 0 {
			t.Fatalf("payload %dB emitted VAD=0 (levelByte=0x%02x) — anomalous silence burst!", sz, lvl)
		}
		dbov := int(lvl & 0x7F)
		if dbov < 16 || dbov > 44 {
			t.Fatalf("payload %dB emitted out-of-range speech -dBov=%d", sz, dbov)
		}
	}

	// Verify size-to-energy correlation: large frames (140B) must have lower -dBov (louder) on average than small frames (22B).
	var sumSmall, sumLarge int
	const samples = 40
	for i := 0; i < samples; i++ {
		nS := wrapMediaRTPWithCipher(out, make([]byte, 22), &media, now.Add(time.Duration(i)*20*time.Millisecond), true, false, nil, tx)
		sumSmall += int(extractAudioLevelExt(t, out[:nS]) & 0x7F)
		nL := wrapMediaRTPWithCipher(out, make([]byte, 140), &media, now.Add(time.Duration(i)*20*time.Millisecond), true, false, nil, tx)
		sumLarge += int(extractAudioLevelExt(t, out[:nL]) & 0x7F)
	}
	if sumLarge >= sumSmall {
		t.Fatalf("expected larger Opus payloads (140B) to be louder (lower -dBov sum) than small ones (22B): largeSum=%d smallSum=%d", sumLarge, sumSmall)
	}

	// Verify idle keepalives can use VAD=0 ONLY with short DTX payloads (<=18B fill -> wire len <= 59B).
	media.rotate()
	sawVAD0 := false
	for i := 0; i < 120; i++ {
		n := wrapMediaRTPWithCipher(out, nil, &media, now.Add(time.Duration(i)*20*time.Millisecond), true, false, nil, tx)
		lvl := extractAudioLevelExt(t, out[:n])
		if (lvl & 0x80) == 0 {
			sawVAD0 = true
			if n > 24+1+18+16 {
				t.Fatalf("idle VAD=0 frame exceeded compact DTX size: wireLen=%d", n)
			}
		}
	}
	if !sawVAD0 {
		t.Fatal("expected idle Markov keepalives to naturally enter DTX (VAD=0)")
	}
}

func TestSTUNBindingRequestICEAttributes(t *testing.T) {
	secret := DeriveSTUNSecret("ice-attrs-secret")
	raw, err := buildSTUNBindingRequest("user123:pass456", secret)
	if err != nil {
		t.Fatalf("buildSTUNBindingRequest: %v", err)
	}

	msg := new(stun.Message)
	msg.Raw = raw
	if err := msg.Decode(); err != nil {
		t.Fatalf("stun.Decode: %v", err)
	}
	if err := stun.Fingerprint.Check(msg); err != nil {
		t.Fatalf("stun Fingerprint check failed: %v", err)
	}
	if err := stun.NewShortTermIntegrity(secret).Check(msg); err != nil {
		t.Fatalf("stun Integrity check failed: %v", err)
	}

	priVal, ok := msg.Attributes.Get(stun.AttrPriority)
	if !ok || len(priVal.Value) != 4 {
		t.Fatalf("missing or invalid PRIORITY attribute: val=%+v ok=%v", priVal, ok)
	}
	pri := binary.BigEndian.Uint32(priVal.Value)
	if (pri>>24) != 126 || (pri&0xff) != 255 {
		t.Fatalf("unexpected ICE host candidate PRIORITY 0x%08x", pri)
	}
	ctrlVal, ok := msg.Attributes.Get(stun.AttrICEControlling)
	if !ok || len(ctrlVal.Value) != 8 {
		t.Fatalf("missing or invalid ICE-CONTROLLING attribute: val=%+v ok=%v", ctrlVal, ok)
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()
	cli := unwrapClientConnPtr(wrapClientPacketConnCustom(udpConn, ClientConfig{STUNSecret: secret}, nil, true))
	defer cli.Close()
	u1, p1, c1 := cli.getICECredentials()
	if u1 == "" || p1 == 0 || c1 == 0 {
		t.Fatalf("expected populated session ICE credentials, got u=%q p=%d c=%d", u1, p1, c1)
	}
	cli.RotateSession()
	u2, p2, c2 := cli.getICECredentials()
	if u1 == u2 || c1 == c2 || p2 == 0 {
		t.Fatalf("expected RotateSession to refresh ICE credentials: (%q,%d,%d) vs (%q,%d,%d)", u1, p1, c1, u2, p2, c2)
	}
}

func TestDTLSClientHelloRecordVersion10AndServerCompat(t *testing.T) {
	var mu sync.Mutex
	var captured [][]byte
	cliConn, srvConn, _, srvAddr := startWebRTCTestPair(t, newVirtualClock(time.Now()), true, nil, func(b []byte, _ net.Addr) {
		cp := append([]byte(nil), b...)
		mu.Lock()
		captured = append(captured, cp)
		mu.Unlock()
	}, nil)

	srvDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = srvConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, rAddr, err := srvConn.ReadFrom(buf)
		if err != nil {
			srvDone <- err
			return
		}
		_, err = srvConn.WriteTo(buf[:n], rAddr)
		srvDone <- err
	}()

	cliDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = cliConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := cliConn.ReadFrom(buf)
		if err == nil && string(buf[:n]) != "dtls-record-ver-check" {
			err = fmt.Errorf("unexpected echo %q", buf[:n])
		}
		cliDone <- err
	}()

	if _, err := cliConn.WriteTo([]byte("dtls-record-ver-check"), srvAddr); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("server exchange failed: %v", err)
	}
	if err := <-cliDone; err != nil {
		t.Fatalf("client read failed: %v", err)
	}

	mu.Lock()
	pkts := append([][]byte(nil), captured...)
	mu.Unlock()

	foundClientHello := false
	for _, p := range pkts {
		if len(p) >= dtlsRecordHeaderLen+dtlsHandshakeHeaderLen+2 &&
			p[0] == dtlsContentTypeHandshake &&
			p[dtlsRecordHeaderLen] == dtlsHandshakeClientHello {
			foundClientHello = true
			if p[1] != dtlsVersion12Major || p[2] != dtlsVersion10Minor {
				t.Fatalf("expected DTLS 1.0 {0xfe, 0xff} ClientHello record version like BoringSSL/Chrome, got {0x%02x, 0x%02x}", p[1], p[2])
			}
			bodyVerOff := dtlsRecordHeaderLen + dtlsHandshakeHeaderLen
			if p[bodyVerOff] != dtlsVersion12Major || p[bodyVerOff+1] != dtlsVersion12Minor {
				t.Fatalf("expected DTLS 1.2 {0xfe, 0xfd} inside ClientHello handshake body, got {0x%02x, 0x%02x}", p[bodyVerOff], p[bodyVerOff+1])
			}
			if !isDTLSPacket(p) {
				t.Fatal("isDTLSPacket must accept DTLS 1.0 ClientHello record version {0xfe, 0xff}")
			}
			break
		}
	}
	if !foundClientHello {
		t.Fatal("did not observe ClientHello packet on wire")
	}
}

func TestRTCPSRTimestampExtrapolation(t *testing.T) {
	var key [16]byte
	var salt [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(salt[:])
	tx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext tx: %v", err)
	}
	rx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext rx: %v", err)
	}

	t0 := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	var media rtpMediaState
	media.rotate()

	out := make([]byte, 1500)
	if n := wrapMediaRTPWithCipher(out, make([]byte, 32), &media, t0, true, false, nil, tx); n == 0 {
		t.Fatal("audio wrap failed")
	}
	if n := wrapMediaRTPWithCipher(out, make([]byte, 300), &media, t0, false, false, nil, tx); n == 0 {
		t.Fatal("video wrap failed")
	}
	aTS0 := atomic.LoadUint32(&media.audioTS)
	vTS0 := atomic.LoadUint32(&media.videoTS)

	t1 := t0.Add(250 * time.Millisecond)

	audRaw := buildSRTCPCompoundReport(&media, t1, true, false, tx)
	audPlain, _, _, ok := decryptSRTCPCompoundWithCiphers(audRaw, rx, nil, 0, 0)
	if !ok || len(audPlain) < 28 || audPlain[1] != PayloadTypeRTCPSR {
		t.Fatalf("decrypt audio SR failed: ok=%v len=%d", ok, len(audPlain))
	}
	gotAudTS := binary.BigEndian.Uint32(audPlain[16:20])
	if wantAudTS := aTS0 + 12000; gotAudTS != wantAudTS {
		t.Fatalf("audio SR RTP_TS mismatch: got %d, want %d (delta=%d)", gotAudTS, wantAudTS, int64(gotAudTS)-int64(aTS0))
	}

	vidRaw := buildSRTCPCompoundReport(&media, t1, false, false, tx)
	vidPlain, _, _, ok := decryptSRTCPCompoundWithCiphers(vidRaw, rx, nil, 0, 0)
	if !ok || len(vidPlain) < 28 || vidPlain[1] != PayloadTypeRTCPSR {
		t.Fatalf("decrypt video SR failed: ok=%v len=%d", ok, len(vidPlain))
	}
	gotVidTS := binary.BigEndian.Uint32(vidPlain[16:20])
	if wantVidTS := vTS0 + 22500; gotVidTS != wantVidTS {
		t.Fatalf("video SR RTP_TS mismatch: got %d, want %d (delta=%d)", gotVidTS, wantVidTS, int64(gotVidTS)-int64(vTS0))
	}
}

type nonClosingPacketConn struct {
	net.PacketConn
}

func (n nonClosingPacketConn) Close() error { return nil }

func TestServerDTLSRehandshakeKeepsPrevRxWindow(t *testing.T) {
	clk := newVirtualClock(time.Date(2026, 11, 11, 15, 0, 0, 0, time.UTC))

	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	serverConn := unwrapServerConnPtr(wrapServerPacketConnCustom(serverUDP, ServerConfig{
		STUNSecrets: []string{testSTUNSecret},
		Strict:      true,
	}, clk.Now, true))
	defer serverConn.Close()

	type srvMsg struct {
		data []byte
		err  error
	}
	srvMsgs := make(chan srvMsg, 16)
	srvStop := make(chan struct{})
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-srvStop:
				return
			default:
			}
			_ = serverConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, _, err := serverConn.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				srvMsgs <- srvMsg{data: cp}
			}
		}
	}()
	defer func() {
		close(srvStop)
		_ = serverConn.Close()
		srvWG.Wait()
	}()

	startReader := func(cli *ClientPacketConn) func() {
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 2048)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = cli.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				_, _, err := cli.ReadFrom(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
		}()
		return func() {
			close(stop)
			_ = cli.Close()
			wg.Wait()
		}
	}

	// Session 1 on clientUDP (fixed ip:port)
	client1 := unwrapClientConnPtr(wrapClientPacketConnCustom(nonClosingPacketConn{clientUDP}, ClientConfig{
		STUNSecret: testSTUNSecret,
	}, clk.Now, true))
	stopClient1 := startReader(client1)

	if _, err := client1.WriteTo([]byte("sess1-hello"), serverUDP.LocalAddr()); err != nil {
		stopClient1()
		t.Fatalf("client1 WriteTo: %v", err)
	}
	select {
	case m := <-srvMsgs:
		if string(m.data) != "sess1-hello" {
			stopClient1()
			t.Fatalf("got %q, want sess1-hello", m.data)
		}
	case <-time.After(3 * time.Second):
		stopClient1()
		t.Fatal("timeout waiting for sess1-hello")
	}

	// Capture two old-key packets before tearing down client1
	pair1 := client1.srtp.Load()
	if pair1 == nil || pair1.tx == nil {
		stopClient1()
		t.Fatal("client1 missing srtp tx pair")
	}
	oldInWindow := make([]byte, 1024)
	nIn := wrapMediaRTPWithCipher(oldInWindow, []byte("trailing-within-15s"), &client1.media, clk.Now(), true, false, nil, pair1.tx)
	oldInWindow = append([]byte(nil), oldInWindow[:nIn]...)

	oldExpired := make([]byte, 1024)
	nExp := wrapMediaRTPWithCipher(oldExpired, []byte("trailing-after-15s"), &client1.media, clk.Now(), true, false, nil, pair1.tx)
	oldExpired = append([]byte(nil), oldExpired[:nExp]...)

	stopClient1()

	// Session 2 on the EXACT SAME clientUDP ip:port triggers fresh DTLS re-handshake on server
	clk.Advance(1 * time.Second)
	client2 := unwrapClientConnPtr(wrapClientPacketConnCustom(nonClosingPacketConn{clientUDP}, ClientConfig{
		STUNSecret: testSTUNSecret,
	}, clk.Now, true))
	stopClient2 := startReader(client2)
	defer stopClient2()

	if _, err := client2.WriteTo([]byte("sess2-hello"), serverUDP.LocalAddr()); err != nil {
		t.Fatalf("client2 WriteTo: %v", err)
	}
	select {
	case m := <-srvMsgs:
		if string(m.data) != "sess2-hello" {
			t.Fatalf("got %q, want sess2-hello", m.data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for sess2-hello")
	}

	// Within 15s grace window: delayed old-key packet from same ip:port must still decrypt via prevRx!
	clk.Advance(3 * time.Second)
	if _, err := clientUDP.WriteTo(oldInWindow, serverUDP.LocalAddr()); err != nil {
		t.Fatalf("inject oldInWindow: %v", err)
	}
	select {
	case m := <-srvMsgs:
		if string(m.data) != "trailing-within-15s" {
			t.Fatalf("expected trailing-within-15s via prevRx, got %q", m.data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server dropped delayed old-key packet inside 15s prevRx window")
	}

	// Past 15s window: old-key packet must be dropped while new-key traffic continues working.
	clk.Advance(15 * time.Second)
	if _, err := clientUDP.WriteTo(oldExpired, serverUDP.LocalAddr()); err != nil {
		t.Fatalf("inject oldExpired: %v", err)
	}
	if _, err := client2.WriteTo([]byte("sess2-after-window"), serverUDP.LocalAddr()); err != nil {
		t.Fatalf("client2 post-window WriteTo: %v", err)
	}
	select {
	case m := <-srvMsgs:
		if string(m.data) != "sess2-after-window" {
			t.Fatalf("expected expired old packet to be dropped and receive sess2-after-window, got %q", m.data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for sess2-after-window")
	}
}

func TestAudioTimestampNoDriftUnderBurstACKs(t *testing.T) {
	var key [16]byte
	copy(key[:], []byte("0123456789abcdef"))
	var salt [12]byte
	copy(salt[:], []byte("0123456789ab"))

	tx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext tx: %v", err)
	}
	rx, err := newSRTPContext(key[:], salt[:])
	if err != nil {
		t.Fatalf("newSRTPContext rx: %v", err)
	}

	t0 := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	var media rtpMediaState
	media.rotate()

	out := make([]byte, 1500)
	if n := wrapMediaRTPWithCipher(out, make([]byte, 32), &media, t0, true, false, nil, tx); n == 0 {
		t.Fatal("initial audio wrap failed")
	}
	ts0 := binary.BigEndian.Uint32(out[4:8])
	prevTS := ts0
	distinctTS := map[uint32]bool{ts0: true}

	// Simulate 100 small QUIC ACKs arriving every 0.5ms (50ms total)
	const burstCount = 100
	var lastTS uint32 = ts0
	for i := 1; i <= burstCount; i++ {
		now := t0.Add(time.Duration(i) * 500 * time.Microsecond)
		n := wrapMediaRTPWithCipher(out, make([]byte, 32), &media, now, true, false, nil, tx)
		if n == 0 {
			t.Fatalf("burst audio wrap #%d failed", i)
		}
		curTS := binary.BigEndian.Uint32(out[4:8])
		if int32(curTS-prevTS) < 0 {
			t.Fatalf("audio RTP TS regressed at #%d: prev=%d cur=%d", i, prevTS, curTS)
		}
		prevTS = curTS
		lastTS = curTS
		distinctTS[curTS] = true
	}

	totalAdvance := int32(lastTS - ts0)
	if totalAdvance < 960 || totalAdvance > 2880 {
		t.Fatalf("audio RTP TS drifted under 50ms ACK burst: advance=%d ticks (want 960..2880, not %d*960)", totalAdvance, burstCount)
	}
	if len(distinctTS) > 4 {
		t.Fatalf("expected coalesced 20ms audio frames during 50ms burst, got %d distinct TS values", len(distinctTS))
	}

	// Verify RTCP Sender Report at t0+50ms aligns with 48kHz wall clock without drift
	srRaw := buildSRTCPCompoundReport(&media, t0.Add(50*time.Millisecond), true, false, tx)
	srPlain, _, _, ok := decryptSRTCPCompoundWithCiphers(srRaw, rx, nil, 0, 0)
	if !ok || len(srPlain) < 28 || srPlain[1] != PayloadTypeRTCPSR {
		t.Fatalf("decrypt audio SR failed: ok=%v len=%d", ok, len(srPlain))
	}
	srTS := binary.BigEndian.Uint32(srPlain[16:20])
	wallWant := ts0 + 2400 // 50ms @ 48kHz
	wallDiff := int32(srTS - wallWant)
	if wallDiff < -480 || wallDiff > 480 {
		t.Fatalf("audio SR RTP TS drifted from 48kHz wall clock: srTS=%d want=%d diff=%d", srTS, wallWant, wallDiff)
	}

	// Also verify normal 20ms-spaced frames still advance by exact 960 ticks per frame
	var pacedMedia rtpMediaState
	pacedMedia.rotate()
	if n := wrapMediaRTPWithCipher(out, make([]byte, 32), &pacedMedia, t0, true, false, nil, tx); n == 0 {
		t.Fatal("paced initial audio wrap failed")
	}
	pacedPrev := binary.BigEndian.Uint32(out[4:8])
	for i := 1; i <= 5; i++ {
		now := t0.Add(time.Duration(i) * 20 * time.Millisecond)
		if n := wrapMediaRTPWithCipher(out, make([]byte, 32), &pacedMedia, now, true, false, nil, tx); n == 0 {
			t.Fatalf("paced audio wrap #%d failed", i)
		}
		cur := binary.BigEndian.Uint32(out[4:8])
		if step := cur - pacedPrev; step != 960 {
			t.Fatalf("20ms Opus frame #%d TS step = %d, want 960", i, step)
		}
		pacedPrev = cur
	}
}

type wireSniffPacketConn struct {
	net.PacketConn
	onWrite func([]byte)
}

func (w *wireSniffPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if w.onWrite != nil && isDTLSPacket(p) {
		cp := make([]byte, len(p))
		copy(cp, p)
		w.onWrite(cp)
	}
	return w.PacketConn.WriteTo(p, addr)
}

func collectDTLSHandshakeMsgs(pkts [][]byte) ([]byte, [][]byte, [][]byte) {
	var types []byte
	var clientHelloRandoms [][]byte
	var hvrCookies [][]byte
	for _, raw := range pkts {
		for off := 0; off+dtlsRecordHeaderLen <= len(raw); {
			ctype := raw[off]
			rlen := int(binary.BigEndian.Uint16(raw[off+11 : off+13]))
			recEnd := off + dtlsRecordHeaderLen + rlen
			if recEnd > len(raw) {
				break
			}
			rec := raw[off+dtlsRecordHeaderLen : recEnd]
			epoch := binary.BigEndian.Uint16(raw[off+3 : off+5])
			if ctype == dtlsContentTypeHandshake && epoch == 0 {
				for h := 0; h+12 <= len(rec); {
					hsType := rec[h]
					fragOff := int(rec[h+6])<<16 | int(rec[h+7])<<8 | int(rec[h+8])
					fragLen := int(rec[h+9])<<16 | int(rec[h+10])<<8 | int(rec[h+11])
					if fragLen < 0 || h+12+fragLen > len(rec) {
						break
					}
					body := rec[h+12 : h+12+fragLen]
					if fragOff == 0 {
						types = append(types, hsType)
						if hsType == dtlsHandshakeClientHello && len(body) >= 35 {
							rnd := make([]byte, 32)
							copy(rnd, body[2:34])
							clientHelloRandoms = append(clientHelloRandoms, rnd)
						} else if hsType == 3 && len(body) >= 3 {
							clen := int(body[2])
							if 3+clen <= len(body) {
								c := make([]byte, clen)
								copy(c, body[3:3+clen])
								hvrCookies = append(hvrCookies, c)
							}
						}
					}
					h += 12 + fragLen
				}
			}
			off = recEnd
		}
	}
	return types, clientHelloRandoms, hvrCookies
}

func TestDTLSMutualAuthHelloVerifyAndCertRequestWire(t *testing.T) {
	clk := newVirtualClock(time.Date(2026, 11, 11, 16, 0, 0, 0, time.UTC))

	serverUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	defer serverUDP.Close()

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	var mu sync.Mutex
	var cliDTLS, srvDTLS [][]byte

	serverConn := unwrapServerConnPtr(wrapServerPacketConnCustom(&wireSniffPacketConn{
		PacketConn: serverUDP,
		onWrite: func(p []byte) {
			mu.Lock()
			srvDTLS = append(srvDTLS, p)
			mu.Unlock()
		},
	}, ServerConfig{
		STUNSecrets: []string{testSTUNSecret},
		Strict:      true,
	}, clk.Now, true))
	defer serverConn.Close()

	clientConn := unwrapClientConnPtr(wrapClientPacketConnCustom(&wireSniffPacketConn{
		PacketConn: clientUDP,
		onWrite: func(p []byte) {
			mu.Lock()
			cliDTLS = append(cliDTLS, p)
			mu.Unlock()
		},
	}, ClientConfig{
		STUNSecret: testSTUNSecret,
	}, clk.Now, true))
	defer clientConn.Close()

	srvMsgs := make(chan string, 4)
	srvStop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-srvStop:
				return
			default:
			}
			_ = serverConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, _, rErr := serverConn.ReadFrom(buf)
			if rErr != nil {
				if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			if n > 0 {
				srvMsgs <- string(buf[:n])
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-srvStop:
				return
			default:
			}
			_ = clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, _, rErr := clientConn.ReadFrom(buf); rErr != nil {
				if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
	}()
	defer func() {
		close(srvStop)
		_ = clientConn.Close()
		_ = serverConn.Close()
		wg.Wait()
	}()

	if _, err := clientConn.WriteTo([]byte("mutual-dtls-ok"), serverUDP.LocalAddr()); err != nil {
		t.Fatalf("client WriteTo failed: %v", err)
	}
	select {
	case got := <-srvMsgs:
		if got != "mutual-dtls-ok" {
			t.Fatalf("server got %q, want mutual-dtls-ok", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for mutual DTLS handshake payload")
	}

	mu.Lock()
	cliCopy := append([][]byte(nil), cliDTLS...)
	srvCopy := append([][]byte(nil), srvDTLS...)
	mu.Unlock()

	srvTypes, _, hvrCookies := collectDTLSHandshakeMsgs(srvCopy)
	cliTypes, cliRandoms, _ := collectDTLSHandshakeMsgs(cliCopy)

	hasType := func(list []byte, target byte) bool {
		for _, v := range list {
			if v == target {
				return true
			}
		}
		return false
	}

	if !hasType(srvTypes, 3) || len(hvrCookies) == 0 || len(hvrCookies[0]) == 0 {
		t.Fatalf("expected server HelloVerifyRequest (3) with non-empty cookie, got types=%v cookies=%v", srvTypes, hvrCookies)
	}
	for _, wantSrv := range []byte{2, 11, 12, 13, 14} {
		if !hasType(srvTypes, wantSrv) {
			t.Fatalf("server handshake missing type %d (got %v)", wantSrv, srvTypes)
		}
	}
	if len(cliRandoms) < 2 {
		t.Fatalf("expected pre- and post-HVR ClientHello messages, got %d ClientHellos", len(cliRandoms))
	}
	if !bytes.Equal(cliRandoms[0], cliRandoms[1]) {
		t.Fatalf("post-HelloVerifyRequest ClientRandom changed (%x -> %x)", cliRandoms[0], cliRandoms[1])
	}
	for _, wantCli := range []byte{1, 11, 16, 15} {
		if !hasType(cliTypes, wantCli) {
			t.Fatalf("client handshake missing RFC 5763 mutual-auth type %d (got %v)", wantCli, cliTypes)
		}
	}
}

func TestHKDFCallPersonaDistinctPerInstanceAndJittered(t *testing.T) {
	p1 := deriveCallPersona([]byte("server-secret-alpha-node-1:192.168.1.10:3478"))
	p2 := deriveCallPersona([]byte("server-secret-beta-node-2:10.0.0.5:3478"))

	if p1.markerBaseUs == p2.markerBaseUs && p1.speechActivePct == p2.speechActivePct && p1.rotationBaseMin == p2.rotationBaseMin {
		t.Fatalf("expected distinct mathematical personas across different secrets/nodes, got p1=%+v p2=%+v", p1, p2)
	}

	// Verify determinism for the same seed
	p1Dup := deriveCallPersona([]byte("server-secret-alpha-node-1:192.168.1.10:3478"))
	if p1 != p1Dup {
		t.Fatalf("expected deterministic persona derivation from same seed, got %+v != %+v", p1, p1Dup)
	}

	// Verify markerDuration jitter: should produce microsecond variance within bounds
	durations := make(map[time.Duration]bool)
	for i := 0; i < 30; i++ {
		d := p1.markerDuration()
		if d < 1500*time.Microsecond || d > 6500*time.Microsecond {
			t.Fatalf("marker duration %v out of bounds [1.5ms, 6.5ms]", d)
		}
		durations[d] = true
	}
	if len(durations) < 3 {
		t.Fatalf("expected microsecond jitter in marker duration across 30 samples, got %d distinct values", len(durations))
	}
}
