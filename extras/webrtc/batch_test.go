package webrtc

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestWritePacketBatch(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen rx: %v", err)
	}
	defer rx.Close()

	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen tx: %v", err)
	}
	defer tx.Close()

	pkts := [][]byte{
		[]byte("slice-one"),
		[]byte("slice-two"),
		[]byte("slice-three"),
	}
	if err := writePacketBatch(tx, pkts, rx.LocalAddr()); err != nil {
		t.Fatalf("writePacketBatch: %v", err)
	}

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [64]byte
	for i, want := range pkts {
		n, _, err := rx.ReadFromUDP(buf[:])
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("packet %d mismatch: got %q want %q", i, buf[:n], want)
		}
	}
}
