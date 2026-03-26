//go:build linux

package common

import "testing"

// Known yescrypt hashes generated with libxcrypt crypt_r() using setting
// "$y$j9T$testsalt$" — regenerate with: go run /tmp/gen_yescrypt.go
var yescryptVectors = []struct {
	password string
	hash     string
}{
	{"abc", "$y$j9T$testsalt$KCYbZL3rHpqJ2QVpT/zpyVQ7hjK4yg44yzrf6otmhcA"},
	{"A1b", "$y$j9T$testsalt$KCPD2qJt.OsHrpjXgSRLUI9/NwkcRa4FXff6osvDnt2"},
	{"???", "$y$j9T$testsalt$KjBhowXpEZrkgMSLwuxgq7ZYB1bj0UTiLvwj8xw0Sk5"},
}

// skipIfYescryptUnavailable calls systemCrypt with a known yescrypt setting and
// skips the test if libxcrypt returns an error (e.g. old glibc without yescrypt).
func skipIfYescryptUnavailable(t *testing.T) {
	t.Helper()
	if _, err := systemCrypt("probe", "$y$j9T$testsalt$"); err != nil {
		t.Skipf("yescrypt unavailable on this system: %v", err)
	}
}

func TestSystemCryptYescrypt(t *testing.T) {
	skipIfYescryptUnavailable(t)
	for _, v := range yescryptVectors {
		got, err := systemCrypt(v.password, v.hash)
		if err != nil {
			t.Errorf("systemCrypt(%q): %v", v.password, err)
			continue
		}
		if got != v.hash {
			t.Errorf("systemCrypt(%q)\n got  %s\n want %s", v.password, got, v.hash)
		}
	}
}

func TestVerifyYescrypt(t *testing.T) {
	skipIfYescryptUnavailable(t)
	for _, v := range yescryptVectors {
		if !Verify("yescrypt", "", v.hash, v.password) {
			t.Errorf("Verify(yescrypt, %q): expected true", v.password)
		}
	}
}

func TestVerifyYescryptWrongPassword(t *testing.T) {
	skipIfYescryptUnavailable(t)
	hash := yescryptVectors[0].hash
	if Verify("yescrypt", "", hash, "wrong") {
		t.Error("Verify(yescrypt, wrong password): expected false")
	}
}

func TestVerifyYescryptBadHash(t *testing.T) {
	skipIfYescryptUnavailable(t)
	// A malformed hash should return false, not panic.
	if Verify("yescrypt", "", "$y$j9T$badsalt$notavalidhash", "abc") {
		t.Error("expected false for malformed yescrypt hash")
	}
}