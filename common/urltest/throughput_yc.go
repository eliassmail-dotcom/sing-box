package urltest

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

const (
	MinDownloadBytesYC = 256 << 10
	MaxDownloadBytesYC = 8 << 20
	MaxDownloadTimeYC  = 20 * time.Second
)

// DownloadSampleYC is a single explicit benchmark result. Setup latency is
// reported separately; the rate measures body transfer, not probe RTT.
type DownloadSampleYC struct {
	Bytes    int64
	Setup    time.Duration
	Transfer time.Duration
}

func (s DownloadSampleYC) BitsPerSecond() float64 {
	if s.Transfer <= 0 || s.Bytes < MinDownloadBytesYC {
		return 0
	}
	return float64(s.Bytes) * 8 / s.Transfer.Seconds()
}

// MeasureDownloadYC is an opt-in, bounded GET via the supplied outbound only.
// No scheduled probes, no upload, no redirect, no implicit proxy/direct
// fallback and no history/selection updates. Caller selects a trusted HTTPS
// test resource and requests one benchmark at a time.
func MeasureDownloadYC(ctx context.Context, link string, detour N.Dialer, limit int64, timeout time.Duration) (DownloadSampleYC, error) {
	var sample DownloadSampleYC
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || detour == nil {
		return sample, errors.New("invalid HTTPS download benchmark")
	}
	if limit < MinDownloadBytesYC || limit > MaxDownloadBytesYC || timeout <= 0 || timeout > MaxDownloadTimeYC {
		return sample, errors.New("invalid download benchmark budget")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(WithMeasureLx(ctx), timeout)
	defer cancel()
	finish := func() {}
	ctx, finish = beginIPWarmupURLTest(ctx, detour)
	defer finish()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(u.Hostname(), port))
		},
		TLSClientConfig: &tls.Config{
			RootCAs: adapter.RootPoolFromContext(ctx),
			Time:    ntp.TimeFuncFromContext(ctx),
		},
		DisableCompression: true,
		DisableKeepAlives:  true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return sample, errors.New("invalid download benchmark request")
	}
	req.Header.Set("Range", "bytes=0-"+strconv.FormatInt(limit-1, 10))
	req.Header.Set("Accept-Encoding", "identity")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return sample, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return sample, errors.New("download benchmark HTTP status rejected")
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return sample, errors.New("download benchmark compression rejected")
	}
	// Measure time to first byte separately, then consume at most the remaining
	// byte budget into a fixed-size buffer. Never buffer the whole response.
	var first [1]byte
	n, err := io.ReadFull(resp.Body, first[:])
	if err != nil || n != 1 {
		return sample, errors.New("download benchmark empty body")
	}
	sample.Setup = time.Since(start)
	bodyStart := time.Now()
	read, err := io.Copy(io.Discard, io.LimitReader(resp.Body, limit-1))
	sample.Bytes = read + 1
	sample.Transfer = time.Since(bodyStart)
	if err != nil {
		return DownloadSampleYC{}, err
	}
	if ctx.Err() != nil {
		return DownloadSampleYC{}, ctx.Err()
	}
	if sample.Bytes < MinDownloadBytesYC {
		return DownloadSampleYC{}, errors.New("download benchmark sample too small")
	}
	return sample, nil
}
