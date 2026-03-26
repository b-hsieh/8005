//go:build linux

package common

/*
#cgo LDFLAGS: -lcrypt
#define _GNU_SOURCE
#include <crypt.h>
#include <stdlib.h>
#include <string.h>

// cryptPassword calls crypt_r (thread-safe) and returns a malloc'd copy of
// the result, or NULL on failure.  Caller must free().
char* cryptPassword(const char* pw, const char* setting) {
    struct crypt_data data;
    memset(&data, 0, sizeof(data));
    char* result = crypt_r(pw, setting, &data);
    if (result == NULL) return NULL;
    return strdup(result);
}
*/
import "C"
import (
	"fmt"
	"unsafe"
)

// systemCrypt calls the system libxcrypt crypt_r() function.
// This is thread-safe and supports yescrypt, bcrypt, SHA-512, SHA-256, MD5.
func systemCrypt(password, setting string) (string, error) {
	cpw := C.CString(password)
	defer C.free(unsafe.Pointer(cpw))
	cs := C.CString(setting)
	defer C.free(unsafe.Pointer(cs))

	result := C.cryptPassword(cpw, cs)
	if result == nil {
		return "", fmt.Errorf("crypt() returned NULL for setting %q", setting)
	}
	defer C.free(unsafe.Pointer(result))
	return C.GoString(result), nil
}
