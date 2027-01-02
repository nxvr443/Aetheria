//go:build linux

package webrtc

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func writePacketBatch(conn net.PacketConn, pkts [][]byte, addr net.Addr) error {
	if len(pkts) == 0 {
		return nil
	}
	if len(pkts) == 1 {
		_, err := conn.WriteTo(pkts[0], addr)
		return err
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		return writePacketLoop(conn, pkts, addr)
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return writePacketLoop(conn, pkts, addr)
	}
	if udpAddr.IP != nil && udpAddr.IP.To4() != nil {
		var msgsArr [maxRTPFragCount]ipv4.Message
		msgs := msgsArr[:len(pkts)]
		for i, pkt := range pkts {
			msgs[i] = ipv4.Message{
				Buffers: [][]byte{pkt},
				Addr:    udpAddr,
			}
		}
		pc := ipv4.NewPacketConn(udpConn)
		for sent := 0; sent < len(msgs); {
			n, err := pc.WriteBatch(msgs[sent:], 0)
			if err != nil {
				return err
			}
			if n <= 0 {
				return writePacketLoop(conn, pkts[sent:], addr)
			}
			sent += n
		}
		return nil
	}
	var msgsArr [maxRTPFragCount]ipv6.Message
	msgs := msgsArr[:len(pkts)]
	for i, pkt := range pkts {
		msgs[i] = ipv6.Message{
			Buffers: [][]byte{pkt},
			Addr:    udpAddr,
		}
	}
	pc := ipv6.NewPacketConn(udpConn)
	for sent := 0; sent < len(msgs); {
		n, err := pc.WriteBatch(msgs[sent:], 0)
		if err != nil {
			return err
		}
		if n <= 0 {
			return writePacketLoop(conn, pkts[sent:], addr)
		}
		sent += n
	}
	return nil
}

func writePacketLoop(conn net.PacketConn, pkts [][]byte, addr net.Addr) error {
	var lastErr error
	for _, pkt := range pkts {
		if _, err := conn.WriteTo(pkt, addr); err != nil {
			lastErr = err
		}
	}
	return lastErr
}
