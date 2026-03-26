package common

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// ---------------------------------------------------------------------------
// Search space – IndexToPassword / PasswordToIndex
// ---------------------------------------------------------------------------

func TestIndexToPasswordKnownValues(t *testing.T) {
	tests := []struct {
		idx  int64
		want string
	}{
		// length-1 band: indices 0..78
		{0, "a"},
		{1, "b"},
		{78, "?"},
		// length-2 band: indices 79..6319
		{79, "aa"},
		{80, "ab"},
		{6319, "??"},
		// length-3 band: indices 6320..499358
		{6320, "aaa"},
		{499358, "???"},
		// length-4 band begins at 499359
		{499359, "aaaa"},
	}
	for _, tt := range tests {
		if got := IndexToPassword(tt.idx); got != tt.want {
			t.Errorf("IndexToPassword(%d) = %q, want %q", tt.idx, got, tt.want)
		}
	}
}

func TestPasswordToIndexKnownValues(t *testing.T) {
	tests := []struct {
		pw   string
		want int64
	}{
		{"a", 0},
		{"b", 1},
		{"?", 78},
		{"aa", 79},
		{"ab", 80},
		{"??", 6319},
		{"aaa", 6320},
		{"???", 499358},
		{"aaaa", 499359},
	}
	for _, tt := range tests {
		if got := PasswordToIndex(tt.pw); got != tt.want {
			t.Errorf("PasswordToIndex(%q) = %d, want %d", tt.pw, got, tt.want)
		}
	}
}

func TestPasswordToIndexInvalid(t *testing.T) {
	if got := PasswordToIndex(""); got != -1 {
		t.Errorf("empty password: expected -1, got %d", got)
	}
	if got := PasswordToIndex("a a"); got != -1 {
		t.Errorf("invalid char (space): expected -1, got %d", got)
	}
}

func TestIndexPasswordRoundtrip(t *testing.T) {
	probes := []int64{0, 1, 100, 1000, 10000, 499358, 499359, 1_000_000}
	for _, idx := range probes {
		pw := IndexToPassword(idx)
		back := PasswordToIndex(pw)
		if back != idx {
			t.Errorf("round-trip failed: idx=%d → %q → %d", idx, pw, back)
		}
	}
}

func TestLengthBandaries(t *testing.T) {
	cs := int64(CharsetLen)
	// Verify the known band boundaries directly via IndexToPassword.
	lastLen3 := cs + cs*cs + cs*cs*cs - 1 // 499358
	firstLen4 := lastLen3 + 1              // 499359
	if got := IndexToPassword(lastLen3); len(got) != 3 {
		t.Errorf("index %d should be length-3, got %q", lastLen3, got)
	}
	if got := IndexToPassword(firstLen4); len(got) != 4 {
		t.Errorf("index %d should be length-4, got %q", firstLen4, got)
	}
}

func TestLengthBoundaries(t *testing.T) {
	cs := int64(CharsetLen)
	// last index of each length band
	lastLen1 := cs - 1
	lastLen2 := cs + cs*cs - 1
	if got := IndexToPassword(lastLen1); len(got) != 1 {
		t.Errorf("index %d should be length-1, got %q", lastLen1, got)
	}
	if got := IndexToPassword(lastLen1 + 1); len(got) != 2 {
		t.Errorf("index %d should be length-2, got %q", lastLen1+1, got)
	}
	if got := IndexToPassword(lastLen2); len(got) != 2 {
		t.Errorf("index %d should be length-2, got %q", lastLen2, got)
	}
	if got := IndexToPassword(lastLen2 + 1); len(got) != 3 {
		t.Errorf("index %d should be length-3, got %q", lastLen2+1, got)
	}
}

// ---------------------------------------------------------------------------
// Protocol – Send / Recv / Decode
// ---------------------------------------------------------------------------

func TestSendRecvRegister(t *testing.T) {
	var buf bytes.Buffer
	payload := RegisterPayload{WorkerID: "host:123", Threads: 4}
	if err := Send(&buf, MsgRegister, payload); err != nil {
		t.Fatalf("Send: %v", err)
	}

	env, err := Recv(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if env.Type != MsgRegister {
		t.Errorf("type = %q, want %q", env.Type, MsgRegister)
	}

	var got RegisterPayload
	if err := Decode(env, &got); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.WorkerID != payload.WorkerID || got.Threads != payload.Threads {
		t.Errorf("decoded %+v, want %+v", got, payload)
	}
}

func TestSendRecvNilPayload(t *testing.T) {
	var buf bytes.Buffer
	if err := Send(&buf, MsgWorkReq, nil); err != nil {
		t.Fatalf("Send nil payload: %v", err)
	}
	env, err := Recv(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if env.Type != MsgWorkReq {
		t.Errorf("type = %q, want %q", env.Type, MsgWorkReq)
	}
}

func TestSendRecvMultipleMessages(t *testing.T) {
	var buf bytes.Buffer
	types := []MsgType{MsgRegister, MsgWorkReq, MsgFound}
	for _, mt := range types {
		if err := Send(&buf, mt, nil); err != nil {
			t.Fatalf("Send %q: %v", mt, err)
		}
	}
	r := bufio.NewReader(&buf)
	for _, want := range types {
		env, err := Recv(r)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if env.Type != want {
			t.Errorf("type = %q, want %q", env.Type, want)
		}
	}
}

func TestRecvInvalidJSON(t *testing.T) {
	r := bufio.NewReader(bytes.NewBufferString("not json\n"))
	if _, err := Recv(r); err == nil {
		t.Error("expected error for invalid JSON, got nil")
	}
}

func TestDecodeWorkUnit(t *testing.T) {
	wu := WorkUnit{UnitID: 5, StartIdx: 100, EndIdx: 200}
	raw, _ := json.Marshal(wu)
	env := &Envelope{Type: MsgWorkUnit, Payload: raw}
	var got WorkUnit
	if err := Decode(env, &got); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got != wu {
		t.Errorf("got %+v, want %+v", got, wu)
	}
}

// ---------------------------------------------------------------------------
// Shadow parsing
// ---------------------------------------------------------------------------

func TestParseShadowHashSHA512(t *testing.T) {
	hashField := "$6$somesalt$hashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhashhash"
	entry, err := parseShadowHash("alice", hashField)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if entry.Algorithm != "sha512" {
		t.Errorf("algo = %q, want sha512", entry.Algorithm)
	}
	if entry.Salt != "$6$somesalt$" {
		t.Errorf("salt = %q, want %q", entry.Salt, "$6$somesalt$")
	}
	if entry.FullHash != hashField {
		t.Errorf("FullHash mismatch")
	}
}

func TestParseShadowHashSHA256(t *testing.T) {
	entry, err := parseShadowHash("bob", "$5$mysalt$hashhashhashhash")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if entry.Algorithm != "sha256" {
		t.Errorf("algo = %q, want sha256", entry.Algorithm)
	}
	if entry.Salt != "$5$mysalt$" {
		t.Errorf("salt = %q, want %q", entry.Salt, "$5$mysalt$")
	}
}

func TestParseShadowHashMD5(t *testing.T) {
	entry, err := parseShadowHash("carol", "$1$mysalt$hashhash")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if entry.Algorithm != "md5" {
		t.Errorf("algo = %q, want md5", entry.Algorithm)
	}
}

func TestParseShadowHashBcrypt(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("abc"), bcrypt.MinCost)
	entry, err := parseShadowHash("dave", string(hash))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if entry.Algorithm != "bcrypt" {
		t.Errorf("algo = %q, want bcrypt", entry.Algorithm)
	}
	// For bcrypt extractSalt returns the full hash
	if entry.FullHash != string(hash) {
		t.Errorf("FullHash mismatch for bcrypt")
	}
}

func TestParseShadowHashUnsupported(t *testing.T) {
	if _, err := parseShadowHash("eve", "$9$unknown$hash"); err == nil {
		t.Error("expected error for unsupported algorithm id")
	}
}

func TestParseShadowHashNoDollarPrefix(t *testing.T) {
	if _, err := parseShadowHash("eve", "noprefixdollar"); err == nil {
		t.Error("expected error for missing $ prefix")
	}
}

func TestParseShadowFromFile(t *testing.T) {
	content := "root:$6$rootsalt$somehash:19000:0:99999:7:::\nalice:$6$alicesalt$alicehash:19000:0:99999:7:::\n"
	f, err := os.CreateTemp(t.TempDir(), "shadow")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	f.WriteString(content)
	f.Close()

	entry, err := ParseShadow(f.Name(), "alice")
	if err != nil {
		t.Fatalf("ParseShadow: %v", err)
	}
	if entry.Username != "alice" {
		t.Errorf("username = %q, want alice", entry.Username)
	}
	if entry.Algorithm != "sha512" {
		t.Errorf("algo = %q, want sha512", entry.Algorithm)
	}

	if _, err := ParseShadow(f.Name(), "nonexistent"); err == nil {
		t.Error("expected error for missing user")
	}
}

// ---------------------------------------------------------------------------
// Hash verification
// ---------------------------------------------------------------------------

func TestVerifyBcrypt(t *testing.T) {
	password := "abc"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	if !Verify("bcrypt", string(hash), string(hash), password) {
		t.Error("bcrypt: correct password not verified")
	}
	if Verify("bcrypt", string(hash), string(hash), "wrong") {
		t.Error("bcrypt: wrong password incorrectly verified")
	}
}

func TestVerifySHA512(t *testing.T) {
	// Hash generated by crypt_r("cat", "$6$testsalt$")
	salt := "$6$testsalt$"
	hash := "$6$testsalt$pwiq.NImRy8euZ1y4uzFTPiejqCc4kz4vEqqjz7q5JMkmidz1HrgIm/vOjLeiKP.VG9DS270cLxdxAeRbzCK/."
	if !Verify("sha512", salt, hash, "cat") {
		t.Error("sha512: correct password not verified")
	}
	if Verify("sha512", salt, hash, "wrong") {
		t.Error("sha512: wrong password incorrectly verified")
	}
}

func TestVerifySHA256(t *testing.T) {
	// Hash generated by crypt_r("cat", "$5$testsalt$")
	salt := "$5$testsalt$"
	hash := "$5$testsalt$AtqSnh9.6ikQh4WpxXNYD/iJaNZkY3Bkxt6sBDuMio9"
	if !Verify("sha256", salt, hash, "cat") {
		t.Error("sha256: correct password not verified")
	}
	if Verify("sha256", salt, hash, "wrong") {
		t.Error("sha256: wrong password incorrectly verified")
	}
}

func TestVerifyMD5(t *testing.T) {
	// Hash generated by crypt_r("cat", "$1$testsalt$")
	salt := "$1$testsalt$"
	hash := "$1$testsalt$7e4lUzikAhrXPR..ee4lI/"
	if !Verify("md5", salt, hash, "cat") {
		t.Error("md5: correct password not verified")
	}
	if Verify("md5", salt, hash, "wrong") {
		t.Error("md5: wrong password incorrectly verified")
	}
}

func TestVerifyUnknownAlgo(t *testing.T) {
	if Verify("unknown", "", "", "password") {
		t.Error("expected false for unknown algorithm")
	}
}

func TestVerifyAllCharsetPasswords(t *testing.T) {
	// Spot-check: a few passwords from the charset using crypt_r-generated hashes
	// Generated with: crypt_r(<pw>, "$6$spot$")
	vectors := []struct{ pw, hash string }{
		{"aaa", "$6$spot$yEu5euFZTSQzW.JDFctLlmOH5nS1nm.FxT3vMisGlJSWDBZkSYUfIQyaluJO8VsUlAaIZil7kM8cYi8GeOEhm/"},
		{"abc", "$6$spot$dw4zYrFzq.5KSKrjaahDO7KY4mSYU9BUB/8s9xA9hqYWOKt5U/kCAK6gRokkhlwz4/EBVjO/7NgcjlXHYbI661"},
		{"A1@", "$6$spot$Tpehsxy/1lVStDEU7md97RVIsPD3BZf95G/Hkeph11f.DDLn8XA0QaFOofToWIOJ2mm/6AFy.qTYWyMGU2wni/"},
		{"???", "$6$spot$zhiZuTSuvhQu03A9Frd8Q13O2AFjru8c/Z1egfuvN9YvDB3tcJZUim3BrTHUAjdq1D1oLsyVGZbpSBh3/FHc8/"},
	}
	for _, v := range vectors {
		if !Verify("sha512", "$6$spot$", v.hash, v.pw) {
			t.Errorf("Verify failed for charset password %q", v.pw)
		}
	}
}

// ---------------------------------------------------------------------------
// parseSaltPrefix
// ---------------------------------------------------------------------------

func TestParseSaltPrefix(t *testing.T) {
	tests := []struct {
		input      string
		wantAlgo   string
		wantRounds int
		wantSalt   string
	}{
		{"$6$somesalt$", "$6", 5000, "somesalt"},
		{"$5$anothersalt$", "$5", 5000, "anothersalt"},
		{"$6$rounds=10000$mysalt$", "$6", 10000, "mysalt"},
		{"$1$salt$", "$1", 5000, "salt"},
	}
	for _, tt := range tests {
		algo, rounds, salt := parseSaltPrefix(tt.input)
		if algo != tt.wantAlgo {
			t.Errorf("parseSaltPrefix(%q) algo = %q, want %q", tt.input, algo, tt.wantAlgo)
		}
		if rounds != tt.wantRounds {
			t.Errorf("parseSaltPrefix(%q) rounds = %d, want %d", tt.input, rounds, tt.wantRounds)
		}
		if salt != tt.wantSalt {
			t.Errorf("parseSaltPrefix(%q) salt = %q, want %q", tt.input, salt, tt.wantSalt)
		}
	}
}