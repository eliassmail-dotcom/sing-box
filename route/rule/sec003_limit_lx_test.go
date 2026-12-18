package rule

import (
	"bytes"
	"strings"
	"testing"
)

// sec003: remote rule-set bodies are untrusted network input and must be
// bounded by the downloader before parsing.
func TestSec003LimitedReadAll(t *testing.T) {
	content, err := limitedReadAll(strings.NewReader("small"), 1024)
	if err != nil {
		t.Fatalf("small body: %v", err)
	}
	if string(content) != "small" {
		t.Fatalf("small body: got %q", content)
	}
	exact := bytes.Repeat([]byte("a"), 16)
	content, err = limitedReadAll(bytes.NewReader(exact), 16)
	if err != nil || len(content) != 16 {
		t.Fatalf("exact limit must pass: len=%d err=%v", len(content), err)
	}
	_, err = limitedReadAll(bytes.NewReader(append(exact, 'b')), 16)
	if err == nil {
		t.Fatalf("oversized body must be rejected")
	}
	if !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("unexpected error: %v", err)
	}
	if sec003MaxRemoteRuleSetBytes <= 0 || sec003MaxRemoteRuleSetBytes > 64<<20 {
		t.Fatalf("unexpected remote rule-set limit: %d", sec003MaxRemoteRuleSetBytes)
	}
}
