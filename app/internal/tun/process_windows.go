//go:build windows

package tun

import (
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet                    = 2
	afInet6                   = 23
	tcpTableOwnerPIDAll       = 5
	udpTableOwnerPID          = 1
	errInsufficientBufferCode = 122
	maxProcessTreeDepth       = 16
	processCacheTTL           = 1500 * time.Millisecond
)

var (
	modIphlpapi             = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")
)

type processNode struct {
	name string
	ppid uint32
}

// processMatcher matches a TUN flow's owning PID (or any ancestor in its process
// tree, so child workers like msedgewebview2.exe inherit the parent app's bypass
// rule) against configured process names or full paths.
type processMatcher struct {
	names map[string]bool
	paths map[string]bool

	mu        sync.Mutex
	snapTime  time.Time
	snapNodes map[uint32]processNode
}

func newProcessMatcher(patterns []string) *processMatcher {
	names := make(map[string]bool)
	paths := make(map[string]bool)
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		pClean := filepath.Clean(p)
		if strings.ContainsAny(p, `\/`) {
			paths[pClean] = true
			names[strings.ToLower(filepath.Base(pClean))] = true
		} else {
			names[p] = true
		}
	}
	if len(names) == 0 && len(paths) == 0 {
		return nil
	}
	return &processMatcher{
		names: names,
		paths: paths,
	}
}

func (m *processMatcher) MatchFlow(network string, source, destination netip.AddrPort) (bool, string) {
	if m == nil {
		return false, ""
	}
	pid := findSocketOwnerPID(network, source, destination)
	if pid == 0 {
		return false, ""
	}
	return m.matchPIDTree(pid)
}

func (m *processMatcher) snapshotProcesses() map[uint32]processNode {
	m.mu.Lock()
	if m.snapNodes != nil && time.Since(m.snapTime) < processCacheTTL {
		nodes := m.snapNodes
		m.mu.Unlock()
		return nodes
	}
	m.mu.Unlock()

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	nodes := make(map[uint32]processNode, 256)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		nodes[entry.ProcessID] = processNode{
			name: strings.ToLower(windows.UTF16ToString(entry.ExeFile[:])),
			ppid: entry.ParentProcessID,
		}
	}

	m.mu.Lock()
	m.snapNodes = nodes
	m.snapTime = time.Now()
	m.mu.Unlock()
	return nodes
}

func (m *processMatcher) matchPIDTree(pid uint32) (bool, string) {
	nodes := m.snapshotProcesses()
	if len(nodes) == 0 {
		return false, ""
	}
	seen := make(map[uint32]bool, maxProcessTreeDepth)
	cur := pid
	for depth := 0; depth < maxProcessTreeDepth && cur != 0; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		node, ok := nodes[cur]
		if !ok {
			break
		}
		if m.names[node.name] {
			return true, node.name
		}
		if len(m.paths) > 0 {
			if fullPath := queryProcessPath(cur); fullPath != "" && m.paths[fullPath] {
				return true, node.name
			}
		}
		cur = node.ppid
	}
	return false, ""
}

func queryProcessPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return strings.ToLower(filepath.Clean(windows.UTF16ToString(buf[:size])))
}

func netPort(v uint32) uint16 {
	return uint16(v&0xff)<<8 | uint16((v>>8)&0xff)
}

func ipv4FromUint32(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
}

func findSocketOwnerPID(network string, source, destination netip.AddrPort) uint32 {
	srcAddr := source.Addr().Unmap()
	srcPort := source.Port()
	dstAddr := destination.Addr().Unmap()
	dstPort := destination.Port()
	isV6 := srcAddr.Is6()

	switch strings.ToLower(network) {
	case "tcp":
		if isV6 {
			return findTCP6OwnerPID(srcAddr, srcPort, dstAddr, dstPort)
		}
		return findTCP4OwnerPID(srcAddr, srcPort, dstAddr, dstPort)
	case "udp":
		if isV6 {
			return findUDP6OwnerPID(srcAddr, srcPort)
		}
		return findUDP4OwnerPID(srcAddr, srcPort)
	default:
		return 0
	}
}

func queryTable(proc *syscall.LazyProc, af, tableClass uint32) []byte {
	var size uint32
	for attempt := 0; attempt < 3; attempt++ {
		_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(tableClass), 0)
		if size == 0 {
			return nil
		}
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(tableClass), 0)
		if r == 0 {
			return buf
		}
		if r != errInsufficientBufferCode {
			return nil
		}
	}
	return nil
}

func findTCP4OwnerPID(srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) uint32 {
	buf := queryTable(procGetExtendedTcpTable, afInet, tcpTableOwnerPIDAll)
	if len(buf) < 4 {
		return 0
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	const rowSize = 24
	var portFallback uint32
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		// MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, owningPid
		localAddr := ipv4FromUint32(*(*uint32)(unsafe.Pointer(&buf[off+4])))
		localPort := netPort(*(*uint32)(unsafe.Pointer(&buf[off+8])))
		if localPort != srcPort {
			continue
		}
		remoteAddr := ipv4FromUint32(*(*uint32)(unsafe.Pointer(&buf[off+12])))
		remotePort := netPort(*(*uint32)(unsafe.Pointer(&buf[off+16])))
		pid := *(*uint32)(unsafe.Pointer(&buf[off+20]))
		if pid == 0 {
			continue
		}
		if remoteAddr == dstAddr && remotePort == dstPort && (localAddr == srcAddr || localAddr.IsUnspecified()) {
			return pid
		}
		if portFallback == 0 && remoteAddr == dstAddr && remotePort == dstPort {
			portFallback = pid
		}
	}
	return portFallback
}

func findTCP6OwnerPID(srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) uint32 {
	buf := queryTable(procGetExtendedTcpTable, afInet6, tcpTableOwnerPIDAll)
	if len(buf) < 4 {
		return 0
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	const rowSize = 56
	var portFallback uint32
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		// MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope[4], localPort[4], remoteAddr[16], remoteScope[4], remotePort[4], state[4], owningPid[4]
		localPort := netPort(*(*uint32)(unsafe.Pointer(&buf[off+20])))
		if localPort != srcPort {
			continue
		}
		var la, ra [16]byte
		copy(la[:], buf[off:off+16])
		copy(ra[:], buf[off+24:off+40])
		localAddr := netip.AddrFrom16(la)
		remoteAddr := netip.AddrFrom16(ra)
		remotePort := netPort(*(*uint32)(unsafe.Pointer(&buf[off+44])))
		pid := *(*uint32)(unsafe.Pointer(&buf[off+52]))
		if pid == 0 {
			continue
		}
		if remoteAddr == dstAddr && remotePort == dstPort && (localAddr == srcAddr || localAddr.IsUnspecified()) {
			return pid
		}
		if portFallback == 0 && remoteAddr == dstAddr && remotePort == dstPort {
			portFallback = pid
		}
	}
	return portFallback
}

func findUDP4OwnerPID(srcAddr netip.Addr, srcPort uint16) uint32 {
	buf := queryTable(procGetExtendedUdpTable, afInet, udpTableOwnerPID)
	if len(buf) < 4 {
		return 0
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	const rowSize = 12
	var portFallback uint32
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		// MIB_UDPROW_OWNER_PID: localAddr, localPort, owningPid
		localAddr := ipv4FromUint32(*(*uint32)(unsafe.Pointer(&buf[off])))
		localPort := netPort(*(*uint32)(unsafe.Pointer(&buf[off+4])))
		if localPort != srcPort {
			continue
		}
		pid := *(*uint32)(unsafe.Pointer(&buf[off+8]))
		if pid == 0 {
			continue
		}
		if localAddr == srcAddr {
			return pid
		}
		if portFallback == 0 && localAddr.IsUnspecified() {
			portFallback = pid
		}
	}
	return portFallback
}

func findUDP6OwnerPID(srcAddr netip.Addr, srcPort uint16) uint32 {
	buf := queryTable(procGetExtendedUdpTable, afInet6, udpTableOwnerPID)
	if len(buf) < 4 {
		return 0
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	const rowSize = 28
	var portFallback uint32
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		// MIB_UDP6ROW_OWNER_PID: localAddr[16], localScope[4], localPort[4], owningPid[4]
		localPort := netPort(*(*uint32)(unsafe.Pointer(&buf[off+20])))
		if localPort != srcPort {
			continue
		}
		var la [16]byte
		copy(la[:], buf[off:off+16])
		localAddr := netip.AddrFrom16(la)
		pid := *(*uint32)(unsafe.Pointer(&buf[off+24]))
		if pid == 0 {
			continue
		}
		if localAddr == srcAddr {
			return pid
		}
		if portFallback == 0 && localAddr.IsUnspecified() {
			portFallback = pid
		}
	}
	return portFallback
}
