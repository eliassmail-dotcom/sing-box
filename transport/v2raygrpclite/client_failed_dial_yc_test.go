package v2raygrpclite

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestFailedDialUnblocksPendingWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	failed := errors.New("test dial failure")
	release := make(chan struct{})
	client := &Client{
		url:  &url.URL{Scheme: "https", Host: "127.0.0.1:1", Path: "/GunService/Tun"},
		host: "127.0.0.1:1",
		transport: &http2.Transport{
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				select {
				case <-release:
					return nil, failed
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			},
		},
	}
	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("handshake"))
		done <- err
	}()
	close(release)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected write error")
		}
	case <-ctx.Done():
		t.Fatal("failed dial left writer blocked")
	}
}
