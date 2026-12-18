package libbox

import "testing"

// sec003: the command server keeps the legacy open transport for an empty
// secret and compares configured secrets in constant time.
func TestSec003CommandSecretEqual(t *testing.T) {
	if sec003CommandAuthEnabled("") {
		t.Fatalf("empty secret must keep the legacy unauthenticated transport")
	}
	if !sec003CommandAuthEnabled("x") {
		t.Fatalf("non-empty secret must enable authentication")
	}
	if !sec003CommandSecretEqual("secret", "secret") {
		t.Fatalf("equal secrets must match")
	}
	if sec003CommandSecretEqual("secret", "secreT") {
		t.Fatalf("different secrets must not match")
	}
	if sec003CommandSecretEqual("secret", "secret-longer") {
		t.Fatalf("different length secrets must not match")
	}
	if sec003CommandSecretEqual("", "secret") {
		t.Fatalf("empty token must not match a configured secret")
	}
}
