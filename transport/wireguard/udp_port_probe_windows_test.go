//go:build windows

package wireguard

import (
	"syscall"
	"unsafe"
)

// udpPortHeldWindows reports whether a local UDP listener owns the port by
// reading the system UDP table. The Unix probe connects a UDP socket and
// reads ECONNREFUSED off the ICMP port-unreachable; on Windows a connected
// UDP socket never surfaces that error (the read just times out), so the
// probe would report every port as held. Binding the port to test it is not
// an option either: the device's bind runs asynchronously after Start and a
// listen_port bind is not retried, so a probe holding the port at that
// instant left the device down for good — the old flake of this suite.
func udpPortHeldWindows(port uint16) bool {
	const (
		afInet           = syscall.AF_INET
		udpTableOwnerPID = 1  // UDP_TABLE_OWNER_PID
		rowSize          = 12 // MIB_UDPROW_OWNER_PID: addr, port, pid
	)
	table := syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")
	size := uint32(0)
	ret, _, _ := table.Call(0, uintptr(unsafe.Pointer(&size)), 1,
		uintptr(afInet), uintptr(udpTableOwnerPID), 0)
	const errorInsufficientBuffer = 122
	if ret != 0 && ret != errorInsufficientBuffer {
		return false
	}
	buf := make([]byte, size)
	ret, _, _ = table.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1,
		uintptr(afInet), uintptr(udpTableOwnerPID), 0)
	if ret != 0 || len(buf) < 4 {
		return false
	}
	num := *(*uint32)(unsafe.Pointer(&buf[0]))
	if int(4+num*rowSize) > len(buf) {
		return false
	}
	// dwLocalPort keeps the port in network byte order in the low word.
	want := uint32(port>>8&0xff) | uint32(port&0xff)<<8
	for i := uint32(0); i < num; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		localPort := *(*uint32)(unsafe.Pointer(&row[4]))
		if localPort&0xffff == want {
			return true
		}
	}
	return false
}
