package tls

import (
	"errors"
	"testing"
)

func TestLXRealityFailurePreservesUpstreamIdentity(t *testing.T) {
	e := lxRealityVerificationFailure{}
	if !errors.Is(e, errRealityVerificationFailed) || !e.LXIPRaceDefinitiveFailure() {
		t.Fatal("lost upstream or IP Race error identity")
	}
}
