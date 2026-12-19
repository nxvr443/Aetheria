package firewall

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

const (
	maxRouteEntries = 4096
	routeEntryTTL   = 5 * time.Minute
)

type routeEntry struct {
	conn     net.PacketConn
	lastSeen int64
}

type userSpaceMultiPortConn struct {
	primary   net.PacketConn
	conns     []net.PacketConn
	readCh    chan packetItem
	closeCh   chan struct{}
	closeOnce sync.Once

	mu       sync.RWMutex
	routeMap map[string]routeEntry
}

type packetItem struct {
	data []byte
	addr net.Addr
	err  error
}

func SetupUserSpaceMultiPort(listenAddr *net.UDPAddr, mainConn net.PacketConn, ports eUtils.PortUnion) (net.PacketConn, io.Closer, error) {
	// Guard against file descriptor exhaustion if a wide port range is supplied
	const maxAuxPorts = 512
	totalPorts := 0
	for _, pr := range ports {
		if pr.End >= pr.Start {
			totalPorts += int(pr.End - pr.Start + 1)
		}
	}
	if totalPorts > maxAuxPorts {
		return nil, nil, fmt.Errorf("userspace multi-port router supports at most %d ports to prevent file descriptor exhaustion (requested %d)", maxAuxPorts, totalPorts)
	}

	mpc := &userSpaceMultiPortConn{
		primary:  mainConn,
		readCh:   make(chan packetItem, 2048),
		closeCh:  make(chan struct{}),
		routeMap: make(map[string]routeEntry),
	}

	mainPort := uint16(listenAddr.Port)
	// Open listeners for all secondary ports
	for _, pr := range ports {
		for p := pr.Start; p <= pr.End; p++ {
			if p == mainPort || p == 0 {
				continue
			}
			auxAddr := &net.UDPAddr{IP: listenAddr.IP, Port: int(p)}
			auxConn, err := net.ListenUDP("udp", auxAddr)
			if err != nil {
				// Clean up already opened conns
				_ = mpc.Close()
				return nil, nil, fmt.Errorf("failed to listen on udp port %d: %w", p, err)
			}
			mpc.conns = append(mpc.conns, auxConn)
		}
	}

	// Start reader goroutines for primary and all aux conns
	go mpc.readWorker(mpc.primary)
	for _, c := range mpc.conns {
		go mpc.readWorker(c)
	}

	return mpc, mpc, nil
}

func (m *userSpaceMultiPortConn) readWorker(c net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.ReadFrom(buf)
		if err != nil {
			select {
			case <-m.closeCh:
				return
			default:
				select {
				case m.readCh <- packetItem{err: err}:
				case <-m.closeCh:
					return
				}
				var netErr net.Error
				if errors.As(err, &netErr) && netErr.Timeout() {
					// Keep the worker alive after SetReadDeadline timeouts without tight-spinning
					// when a past deadline has not yet been cleared.
					timer := time.NewTimer(10 * time.Millisecond)
					select {
					case <-m.closeCh:
						timer.Stop()
						return
					case <-timer.C:
						continue
					}
				}
				return
			}
		}
		if n > 0 && addr != nil {
			key := addr.String()
			now := time.Now().UnixNano()
			m.mu.Lock()
			if _, exists := m.routeMap[key]; !exists && len(m.routeMap) >= maxRouteEntries {
				cutoff := now - routeEntryTTL.Nanoseconds()
				for k, v := range m.routeMap {
					if v.lastSeen < cutoff {
						delete(m.routeMap, k)
					}
				}
				if len(m.routeMap) >= maxRouteEntries {
					var oldestKey string
					var oldestTime int64
					first := true
					for k, v := range m.routeMap {
						if first || v.lastSeen < oldestTime {
							oldestKey = k
							oldestTime = v.lastSeen
							first = false
						}
					}
					if !first {
						delete(m.routeMap, oldestKey)
					}
				}
			}
			m.routeMap[key] = routeEntry{conn: c, lastSeen: now}
			m.mu.Unlock()

			payload := make([]byte, n)
			copy(payload, buf[:n])

			select {
			case m.readCh <- packetItem{data: payload, addr: addr}:
			case <-m.closeCh:
				return
			}
		}
	}
}

func (m *userSpaceMultiPortConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case <-m.closeCh:
		return 0, nil, net.ErrClosed
	case item := <-m.readCh:
		if item.err != nil {
			return 0, nil, item.err
		}
		if len(p) < len(item.data) {
			return 0, nil, io.ErrShortBuffer
		}
		copied := copy(p, item.data)
		return copied, item.addr, nil
	}
}

func (m *userSpaceMultiPortConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if addr == nil {
		return 0, errors.New("userspace multi-port router: nil destination address")
	}
	m.mu.RLock()
	entry, ok := m.routeMap[addr.String()]
	m.mu.RUnlock()
	if ok && entry.conn != nil {
		return entry.conn.WriteTo(p, addr)
	}
	return m.primary.WriteTo(p, addr)
}

func (m *userSpaceMultiPortConn) Close() error {
	m.closeOnce.Do(func() {
		close(m.closeCh)
		_ = m.primary.Close()
		for _, c := range m.conns {
			_ = c.Close()
		}
	})
	return nil
}

func (m *userSpaceMultiPortConn) LocalAddr() net.Addr {
	return m.primary.LocalAddr()
}

func (m *userSpaceMultiPortConn) SetDeadline(t time.Time) error {
	_ = m.primary.SetDeadline(t)
	for _, c := range m.conns {
		_ = c.SetDeadline(t)
	}
	return nil
}

func (m *userSpaceMultiPortConn) SetReadDeadline(t time.Time) error {
	_ = m.primary.SetReadDeadline(t)
	for _, c := range m.conns {
		_ = c.SetReadDeadline(t)
	}
	return nil
}

func (m *userSpaceMultiPortConn) SetWriteDeadline(t time.Time) error {
	_ = m.primary.SetWriteDeadline(t)
	for _, c := range m.conns {
		_ = c.SetWriteDeadline(t)
	}
	return nil
}
