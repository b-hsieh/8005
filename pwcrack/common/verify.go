// Package common – hash verification for all supported algorithms.
package common

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Verify returns true if candidate hashes to the stored hash described by entry.
func Verify(algo, salt, fullHash, candidate string) bool {
	switch algo {
	case "bcrypt":
		// bcrypt.CompareHashAndPassword is the canonical check.
		err := bcrypt.CompareHashAndPassword([]byte(fullHash), []byte(candidate))
		return err == nil

	case "sha512", "sha256", "md5", "yescrypt":
		// All crypt(3) algorithms are verified via libxcrypt crypt_r() on Linux.
		// On Windows systemCrypt returns an error and verification returns false.
		return verifyCrypt(candidate, fullHash)

	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// SHA-512 / SHA-256 / MD5 – Linux sha-crypt implementation (RFC-compatible)
// ---------------------------------------------------------------------------

// verifySHA hashes candidate with the given salt-prefix and compares.
func verifySHA(candidate, saltPrefix, fullHash string, hf func([]byte) []byte) bool {
	computed := shaCrypt(candidate, saltPrefix, hf)
	return computed == fullHash
}

// shaCrypt implements the sha-crypt algorithm used by glibc for $5$ and $6$.
// saltPrefix is the form "$6$rounds=N$salt$" or "$6$salt$".
func shaCrypt(password, saltPrefix string, hf func([]byte) []byte) string {
	algoID, rounds, salt := parseSaltPrefix(saltPrefix)
	return shaCryptFull(algoID, []byte(password), []byte(salt), rounds, hf)
}

func shaCryptFull(algo string, pw, salt []byte, rounds int, hf func([]byte) []byte) string {
	// Digest B
	dB := hf(concat(pw, salt, pw))

	// Digest A
	aInput := concat(pw, salt)
	plen := len(pw)
	for i := plen; i > 0; i -= len(dB) {
		if i > len(dB) {
			aInput = append(aInput, dB...)
		} else {
			aInput = append(aInput, dB[:i]...)
		}
	}
	// Add bits based on password length
	for i := plen; i > 0; i >>= 1 {
		if i&1 != 0 {
			aInput = append(aInput, dB...)
		} else {
			aInput = append(aInput, pw...)
		}
	}
	dA := hf(aInput)

	// Digest P = hash(repeat(password, len(password)))
	pInput := make([]byte, 0, plen*plen)
	for i := 0; i < plen; i++ {
		pInput = append(pInput, pw...)
	}
	dP := hf(pInput)

	// P string: repeat dP to fill len(password)
	pStr := make([]byte, plen)
	for i := 0; i < plen; i++ {
		pStr[i] = dP[i%len(dP)]
	}

	// Digest S
	slen := 16 + int(dA[0])
	sInput := make([]byte, 0, slen*len(salt))
	for i := 0; i < slen; i++ {
		sInput = append(sInput, salt...)
	}
	dS := hf(sInput)
	sStr := make([]byte, len(salt))
	for i := range sStr {
		sStr[i] = dS[i%len(dS)]
	}

	// Rounds
	dC := dA
	for i := 0; i < rounds; i++ {
		cInput := make([]byte, 0, len(pw)+len(dA)+len(salt))
		if i&1 != 0 {
			cInput = append(cInput, pStr...)
		} else {
			cInput = append(cInput, dC...)
		}
		if i%3 != 0 {
			cInput = append(cInput, sStr...)
		}
		if i%7 != 0 {
			cInput = append(cInput, pStr...)
		}
		if i&1 != 0 {
			cInput = append(cInput, dC...)
		} else {
			cInput = append(cInput, pStr...)
		}
		dC = hf(cInput)
	}

	// Encode
	var sb strings.Builder
	if rounds == 5000 {
		sb.WriteString(algo + "$" + string(salt) + "$")
	} else {
		sb.WriteString(fmt.Sprintf("%s$rounds=%d$%s$", algo, rounds, string(salt)))
	}

	if algo == "$6" {
		sb.WriteString(b64sha(dC, sha512Order))
	} else if algo == "$5" {
		sb.WriteString(b64sha(dC, sha256Order))
	} else {
		sb.WriteString(b64sha(dC, md5Order))
	}
	return sb.String()
}

// parseSaltPrefix parses a shadow salt prefix and returns the algorithm ID,
// rounds count (as int), and the raw salt string.
// Input examples: "$6$somesalt$"  or  "$6$rounds=10000$somesalt$"
func parseSaltPrefix(prefix string) (algoID string, rounds int, saltStr string) {
	prefix = strings.TrimSuffix(prefix, "$")
	parts := strings.Split(prefix, "$")
	// parts[0]="", parts[1]=algo id, parts[2...]=params/salt
	if len(parts) < 3 {
		return "$6", 5000, ""
	}
	algoID = "$" + parts[1]
	rounds = 5000
	if len(parts) == 3 {
		saltStr = parts[2]
	} else if len(parts) >= 4 {
		if strings.HasPrefix(parts[2], "rounds=") {
			fmt.Sscanf(parts[2], "rounds=%d", &rounds)
			saltStr = parts[3]
		} else {
			saltStr = parts[2]
		}
	}
	return algoID, rounds, saltStr
}

func concat(slices ...[]byte) []byte {
	var out []byte
	for _, s := range slices {
		out = append(out, s...)
	}
	return out
}

func sha512Hash(b []byte) []byte { h := sha512.Sum512(b); return h[:] }
func sha256Hash(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
func md5Hash(b []byte) []byte    { h := md5.Sum(b); return h[:] }

// ---------------------------------------------------------------------------
// Base-64 encoding used by sha-crypt (non-standard alphabet, column order)
// ---------------------------------------------------------------------------

const cryptB64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func b64From3(b2, b1, b0 byte, n int) string {
	w := (uint(b2) << 16) | (uint(b1) << 8) | uint(b0)
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = cryptB64[w&0x3f]
		w >>= 6
	}
	return string(out)
}

// sha512 byte permutation order for base64 output
var sha512Order = [][3]int{
	{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4},
	{47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51},
	{31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35},
	{15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19},
	{62, 20, 41},
}

var sha256Order = [][3]int{
	{0, 10, 20}, {21, 1, 11}, {12, 22, 2}, {3, 13, 23}, {24, 4, 14},
	{15, 25, 5}, {6, 16, 26}, {27, 7, 17}, {18, 28, 8}, {9, 19, 29},
}

var md5Order = [][3]int{
	{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5},
}

func b64sha(digest []byte, order [][3]int) string {
	var sb strings.Builder
	for _, trio := range order {
		n := 4
		if trio[2] >= len(digest) {
			n = 2
		} else if trio[1] >= len(digest) {
			n = 3
		}
		var b0, b1, b2 byte
		if trio[0] < len(digest) {
			b0 = digest[trio[0]]
		}
		if trio[1] < len(digest) {
			b1 = digest[trio[1]]
		}
		if trio[2] < len(digest) {
			b2 = digest[trio[2]]
		}
		sb.WriteString(b64From3(b2, b1, b0, n))
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// yescrypt – platform-specific dispatch (see crypt_cgo.go / crypt_windows.go)
// ---------------------------------------------------------------------------

// verifyCrypt delegates to the platform-specific systemCrypt implementation.
// Linux: calls libxcrypt crypt_r() via CGo.
// Windows: returns false (yescrypt unsupported).
func verifyCrypt(candidate, fullHash string) bool {
	result, err := systemCrypt(candidate, fullHash)
	if err != nil {
		return false
	}
	return result == fullHash
}
