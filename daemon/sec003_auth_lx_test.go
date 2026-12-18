package daemon

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// sec003: the daemon bearer check must stay open for an empty secret (attached
// in-process service) and reject missing or malformed authorization otherwise.
func TestSec003Authenticate(t *testing.T) {
	if err := authenticate(context.Background(), ""); err != nil {
		t.Fatalf("empty secret must allow: %v", err)
	}
	const secret = "sec003-daemon-secret"
	unauthorized := func(ctx context.Context) {
		t.Helper()
		err := authenticate(ctx, secret)
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("want Unauthenticated, got %v", err)
		}
	}
	unauthorized(context.Background())
	unauthorized(metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Basic "+secret)))
	unauthorized(metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer wrong")))
	unauthorized(metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+secret[:4])))
	ok := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+secret))
	if err := authenticate(ok, secret); err != nil {
		t.Fatalf("valid bearer must allow: %v", err)
	}
}
