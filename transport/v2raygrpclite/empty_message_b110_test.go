package v2raygrpclite

import (
	"bytes"
	"io"
	"testing"
)

func TestB110ReadSkipsEmptyGRPCMessages(t *testing.T) {
	// An empty frame, an encoded empty bytes field, then a non-empty frame.
	stream := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x0a, 0, 0, 0, 0, 0, 5, 0x0a, 3, 'a', 'b', 'c'}
	conn := newGunConn(bytes.NewReader(stream), io.Discard, nil)
	defer conn.Close()
	got := make([]byte, 3)
	n, err := conn.Read(got)
	if err != nil || n != 3 || string(got) != "abc" {
		t.Fatalf("read: %d %q %v", n, got, err)
	}
}
