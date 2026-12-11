package v2rayhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type b107RoundTripper func(*http.Request) (*http.Response, error)

func (f b107RoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestB107HTTP2FailedHandshakeUnblocksWriter(t *testing.T) {
	for _, tc := range []struct {
		name string
		rt   b107RoundTripper
	}{
		{"transport", func(*http.Request) (*http.Response, error) {
			return nil, errors.New("handshake failure")
		}},
		{"status", func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 503, Status: "503 Service Unavailable", Body: io.NopCloser(strings.NewReader(""))}, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{http2: true}
			c.transport.Store(tc.rt)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := c.dialHTTP2(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			done := make(chan error, 1)
			go func() {
				_, err := conn.Write([]byte("payload"))
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("write succeeded after failed handshake")
				}
			case <-time.After(time.Second):
				t.Fatal("upload remained blocked after failed handshake")
			}
		})
	}
}
