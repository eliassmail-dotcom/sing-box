package clashapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// sec003: the authentication middleware must reject unauthenticated and
// malformed requests when a secret is configured, accept the bearer token and
// the websocket query token, and keep the legacy open behaviour for an empty
// secret (loopback-only config without a secret).
func TestSec003Authentication(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	const secret = "sec003-test-secret"
	protected := authentication(secret)(ok)

	cases := []struct {
		name    string
		request func() *http.Request
		status  int
	}{
		{
			name: "missing header",
			request: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/proxies", nil)
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "wrong secret",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/proxies", nil)
				request.Header.Set("Authorization", "Bearer wrong")
				return request
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "wrong scheme",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/proxies", nil)
				request.Header.Set("Authorization", "Basic "+secret)
				return request
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "prefix secret",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/proxies", nil)
				request.Header.Set("Authorization", "Bearer "+secret[:4])
				return request
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "correct secret",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/proxies", nil)
				request.Header.Set("Authorization", "Bearer "+secret)
				return request
			},
			status: http.StatusOK,
		},
		{
			name: "websocket query token",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/traffic?token="+secret, nil)
				request.Header.Set("Upgrade", "websocket")
				return request
			},
			status: http.StatusOK,
		},
		{
			name: "websocket wrong query token",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/traffic?token=nope", nil)
				request.Header.Set("Upgrade", "websocket")
				return request
			},
			status: http.StatusUnauthorized,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			protected.ServeHTTP(recorder, tc.request())
			if recorder.Code != tc.status {
				t.Fatalf("status: got %d, want %d", recorder.Code, tc.status)
			}
		})
	}
}

func TestSec003AuthenticationEmptySecretStaysOpen(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	open := authentication("")(ok)
	recorder := httptest.NewRecorder()
	open.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/proxies", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("empty secret must keep legacy open behaviour, got %d", recorder.Code)
	}
}

func TestSec003LocalHTTPServerTimeouts(t *testing.T) {
	server := newLocalHTTPServer("127.0.0.1:9090", http.NotFoundHandler(), context.Background())
	if server.ReadHeaderTimeout != sec003LocalHeaderTimeout || server.ReadHeaderTimeout <= 0 {
		t.Fatalf("ReadHeaderTimeout: got %v, want %v", server.ReadHeaderTimeout, sec003LocalHeaderTimeout)
	}
	if server.IdleTimeout <= 0 {
		t.Fatalf("IdleTimeout: got %v, want positive", server.IdleTimeout)
	}
	if server.MaxHeaderBytes != sec003LocalMaxHeaderSize {
		t.Fatalf("MaxHeaderBytes: got %d, want %d", server.MaxHeaderBytes, sec003LocalMaxHeaderSize)
	}
	// long-lived streaming endpoints keep working, so no global read/write deadline
	if server.ReadTimeout != 0 || server.WriteTimeout != 0 {
		t.Fatalf("ReadTimeout/WriteTimeout must stay zero, got %v/%v", server.ReadTimeout, server.WriteTimeout)
	}
	if server.Addr != "127.0.0.1:9090" {
		t.Fatalf("Addr: got %q", server.Addr)
	}
}

// sec003: a body over the cap must be rejected by the server-side body limit
// middleware before the handler can consume it.
func TestSec003LimitRequestBody(t *testing.T) {
	var readErr error
	var readBytes int
	handler := sec003LimitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, err := io.ReadAll(r.Body)
		readErr = err
		readBytes = len(content)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	body := strings.Repeat("a", sec003LocalMaxBodySize+64)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/proxies/demo", strings.NewReader(body))
	handler.ServeHTTP(recorder, request)
	if recorder.Code == http.StatusOK {
		t.Fatalf("oversized body must be rejected, got %d", recorder.Code)
	}
	if readErr == nil {
		t.Fatalf("oversized body must fail while reading, got %d bytes", readBytes)
	}

	// a normal body passes untouched
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPut, "/proxies/demo", strings.NewReader("small"))
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || readErr != nil || readBytes != 5 {
		t.Fatalf("small body: got status %d, err %v, bytes %d", recorder.Code, readErr, readBytes)
	}
}

// sec003: the external UI archive is untrusted network input and must be
// bounded by the download handler.
func TestSec003DownloadZIPLimits(t *testing.T) {
	// the declared limits must stay in place
	if sec003MaxExternalUIBytes > 64<<20 {
		t.Fatalf("download body limit too large: %d", sec003MaxExternalUIBytes)
	}
	if sec003MaxExternalUIUncompressedBytes > 256<<20 {
		t.Fatalf("uncompressed limit too large: %d", sec003MaxExternalUIUncompressedBytes)
	}
	if sec003MaxExternalUIFiles > 4096 {
		t.Fatalf("entry count limit too large: %d", sec003MaxExternalUIFiles)
	}
	if sec003ExternalUIDownloadTimeout <= 0 || sec003ExternalUIHeaderTimeout <= 0 {
		t.Fatalf("download timeouts must be positive")
	}
}
