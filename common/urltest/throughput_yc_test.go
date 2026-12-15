package urltest

import (
	"context"
	"testing"
	"time"
)

func TestDownloadSampleYCSeparatesSetupAndThroughput(t *testing.T) {
	sample := DownloadSampleYC{Bytes: 1 << 20, Setup: 2 * time.Second, Transfer: time.Second}
	if got := sample.BitsPerSecond(); got != 8388608 {
		t.Fatalf("throughput includes setup or wrong units: %f", got)
	}
	sample.Setup = 20 * time.Second
	if sample.BitsPerSecond() != 8388608 {
		t.Fatal("RTT affected throughput")
	}
	if (DownloadSampleYC{Bytes: 1, Transfer: time.Second}).BitsPerSecond() != 0 {
		t.Fatal("small sample treated as valid")
	}
}

func TestDownloadYCRejectsUnsafeRequestsBeforeDial(t *testing.T) {
	for _, link := range []string{"http://example.org", "https://user:pass@example.org", "https://example.org/#fragment", "https://"} {
		if _, err := MeasureDownloadYC(context.Background(), link, nil, MinDownloadBytesYC, time.Second); err == nil {
			t.Fatalf("accepted unsafe benchmark %q", link)
		}
	}
}
