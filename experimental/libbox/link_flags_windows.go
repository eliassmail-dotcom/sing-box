//go:build windows

package libbox

import (
	"net"
)

// linkFlags maps the raw interface flags handed over by the platform
// interface provider onto net.Flags. The bit layout is the provider-side
// contract, not a Windows API value: the bundle tests and the other
// platforms use the classic IFF_* layout, so Windows keeps it too instead
// of panicking (the old stub made any NetworkInterfaces walk crash the box
// start as soon as a platform supplied interfaces).
func linkFlags(rawFlags uint32) net.Flags {
	const (
		iffUp           = 0x1
		iffBroadcast    = 0x2
		iffLoopback     = 0x8
		iffPointToPoint = 0x10
		iffRunning      = 0x40
		iffMulticast    = 0x1000
	)
	var f net.Flags
	if rawFlags&iffUp != 0 {
		f |= net.FlagUp
	}
	if rawFlags&iffRunning != 0 {
		f |= net.FlagRunning
	}
	if rawFlags&iffBroadcast != 0 {
		f |= net.FlagBroadcast
	}
	if rawFlags&iffLoopback != 0 {
		f |= net.FlagLoopback
	}
	if rawFlags&iffPointToPoint != 0 {
		f |= net.FlagPointToPoint
	}
	if rawFlags&iffMulticast != 0 {
		f |= net.FlagMulticast
	}
	return f
}
