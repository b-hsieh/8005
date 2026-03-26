//go:build windows

package common

import "fmt"

// systemCrypt is not available on Windows. All crypt(3) algorithms
// (yescrypt, sha512, sha256, md5) require libxcrypt which is Linux-only.
func systemCrypt(password, setting string) (string, error) {
	return "", fmt.Errorf("crypt(3) is not supported on Windows: libxcrypt is Linux-only")
}
