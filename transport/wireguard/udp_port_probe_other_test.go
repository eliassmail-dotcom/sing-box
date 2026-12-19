//go:build !windows

package wireguard

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"
)

// udpPortHeld reports whether something listens on the UDP port, without
// binding it: a datagram to a port nobody holds comes back as ICMP port
// unreachable, which a connected socket reads as ECONNREFUSED; a held port
// (the device drops the junk byte) stays silent. The probe must not bind the
// port itself: the device's bind runs asynchronously after Start, a listen_port
// bind is not retried, and a probe holding the port at that instant left the
// device down for good ("address already in use", the old flake of this file).
// Windows reads the port from the system UDP table instead (see the .windows
// file): a connected UDP socket there never surfaces the ICMP error.
func udpPortHeld(port uint16) bool {
	conn, err := net.Dial("udp4", "127.0.0.1:"+strconv.Itoa(int(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err = conn.Write([]byte{0}); err != nil {
		return !errors.Is(err, syscall.ECONNREFUSED)
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = conn.Read(make([]byte, 1))
	return !errors.Is(err, syscall.ECONNREFUSED)
}
