//go:build !linux

package webrtc

import "net"

func writePacketBatch(conn net.PacketConn, pkts [][]byte, addr net.Addr) error {
	var lastErr error
	for _, pkt := range pkts {
		if _, err := conn.WriteTo(pkt, addr); err != nil {
			lastErr = err
		}
	}
	return lastErr
}
