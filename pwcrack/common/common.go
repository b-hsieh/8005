// Package common contains shared types, protocol framing, and search-space utilities.
package common

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
)

// ---------------------------------------------------------------------------
// Character set & search space
// ---------------------------------------------------------------------------

// Charset is the legal password character set.
// Letters (52) + digits (10) + symbols (17): @ # % ^ & * ( ) _ + - = . , : ; ?
const Charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#%^&*()_+-=.,:;?"

// CharsetLen is len(Charset).
const CharsetLen = len(Charset)


// lengthOffset returns the global index at which passwords of length l begin.
// Length 1 starts at 0, length 2 at CharsetLen^1, length 3 at CharsetLen^1 + CharsetLen^2, etc.
func lengthOffset(l int) int64 {
	cs := int64(CharsetLen)
	offset, p := int64(0), int64(1)
	for i := 1; i < l; i++ {
		p *= cs
		offset += p
	}
	return offset
}

// IndexToPassword converts a linear index to a candidate string.
// Length-1 passwords come first (index 0 → "a"), then length-2
// (index 79 → "aa"), and so on with no upper bound on length.
func IndexToPassword(idx int64) string {
	cs := int64(CharsetLen)
	offset := int64(0)
	for l := 1; ; l++ {
		// Compute cs^l with overflow detection.
		count := int64(1)
		overflow := false
		for i := 0; i < l; i++ {
			if count > math.MaxInt64/cs {
				overflow = true
				break
			}
			count *= cs
		}
		if overflow {
			break
		}
		if idx < offset+count {
			localIdx := idx - offset
			b := make([]byte, l)
			for i := l - 1; i >= 0; i-- {
				b[i] = Charset[localIdx%cs]
				localIdx /= cs
			}
			return string(b)
		}
		offset += count
	}
	return "" // idx out of representable range
}

// PasswordToIndex is the inverse of IndexToPassword. Returns -1 if pw is
// empty or contains a character not in Charset.
func PasswordToIndex(pw string) int64 {
	l := len(pw)
	if l < 1 {
		return -1
	}
	cs := int64(CharsetLen)
	var idx int64
	for _, ch := range pw {
		pos := strings.IndexRune(Charset, ch)
		if pos < 0 {
			return -1
		}
		idx = idx*cs + int64(pos)
	}
	return lengthOffset(l) + idx
}

// ---------------------------------------------------------------------------
// Message types
// ---------------------------------------------------------------------------

// MsgType identifies the kind of protocol message.
type MsgType string

const (
	// Worker → Controller
	MsgRegister   MsgType = "REGISTER"
	MsgWorkReq    MsgType = "WORK_REQ"
	MsgFound      MsgType = "FOUND"
	MsgHeartbeat  MsgType = "HEARTBEAT"
	MsgCheckpoint MsgType = "CHECKPOINT"
	MsgDone       MsgType = "DONE" // worker exhausted its unit without finding

	// Controller → Worker
	MsgJobParams    MsgType = "JOB_PARAMS"
	MsgWorkUnit     MsgType = "WORK_UNIT"
	MsgStop         MsgType = "STOP"
	MsgNoWork       MsgType = "NO_WORK"
	MsgAck          MsgType = "ACK"
	MsgHeartbeatReq MsgType = "HEARTBEAT_REQ"
)

// Envelope wraps every message with a type tag so the receiver can decode.
type Envelope struct {
	Type    MsgType         `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// ---------------------------------------------------------------------------
// Payload structs
// ---------------------------------------------------------------------------

// RegisterPayload is sent by a worker on first connect.
type RegisterPayload struct {
	WorkerID string `json:"worker_id"` // e.g. hostname:pid
	Threads  int    `json:"threads"`
}

// JobParams is sent by the controller after registration.
type JobParams struct {
	Algorithm          string `json:"algorithm"`           // yescrypt|bcrypt|sha256|sha512|md5
	Salt               string `json:"salt"`                // raw salt string from shadow
	Hash               string `json:"hash"`                // full hash field from shadow
	ChunkSize          int64  `json:"chunk_size"`          // candidates per work unit
	HeartbeatInterval  int    `json:"heartbeat_interval"`  // seconds
	CheckpointInterval int64  `json:"checkpoint_interval"` // candidates between checkpoints
}

// WorkUnit describes a disjoint slice of the global search space.
type WorkUnit struct {
	UnitID   int64 `json:"unit_id"`
	StartIdx int64 `json:"start_idx"`
	EndIdx   int64 `json:"end_idx"` // exclusive
}

// FoundPayload is sent when a worker finds the password.
type FoundPayload struct {
	Password string `json:"password"`
	Index    int64  `json:"index"`
	WorkerID string `json:"worker_id"`
}

// HeartbeatPayload is the worker's response to a heartbeat request.
type HeartbeatPayload struct {
	WorkerID      string  `json:"worker_id"`
	DeltaTested   int64   `json:"delta_tested"`
	TotalTested   int64   `json:"total_tested"`
	ThreadsActive int     `json:"threads_active"`
	CurrentRate   float64 `json:"current_rate"` // candidates/sec since last HB
	CurrentUnitID int64   `json:"current_unit_id"`
}

// CheckpointPayload reports a worker's progress within its current unit.
type CheckpointPayload struct {
	WorkerID string `json:"worker_id"`
	UnitID   int64  `json:"unit_id"`
	Progress int64  `json:"progress"` // candidates tested so far in this unit
}

// DonePayload signals exhaustion of a work unit without finding the password.
type DonePayload struct {
	WorkerID string `json:"worker_id"`
	UnitID   int64  `json:"unit_id"`
}

// StopPayload carries an optional found password.
type StopPayload struct {
	Found    bool   `json:"found"`
	Password string `json:"password,omitempty"`
}

// ---------------------------------------------------------------------------
// Framed JSON I/O  (newline-delimited JSON)
// ---------------------------------------------------------------------------

// Send marshals v as an Envelope and writes it as a single newline-terminated
// JSON line to w.
func Send(w io.Writer, msgType MsgType, v interface{}) error {
	var raw json.RawMessage
	if v != nil {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		raw = b
	}
	env := Envelope{Type: msgType, Payload: raw}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// Recv reads one newline-terminated JSON envelope from r.
func Recv(r *bufio.Reader) (*Envelope, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, fmt.Errorf("empty line")
	}
	var env Envelope
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		return nil, err
	}
	return &env, nil
}

// Decode unmarshals env.Payload into v.
func Decode(env *Envelope, v interface{}) error {
	return json.Unmarshal(env.Payload, v)
}

// ---------------------------------------------------------------------------
// Shadow file parsing
// ---------------------------------------------------------------------------

// ShadowEntry holds the parsed fields of a shadow password entry.
type ShadowEntry struct {
	Username  string
	Algorithm string // "yescrypt","bcrypt","sha512","sha256","md5"
	Salt      string // everything the crypt call needs as salt (incl. $ markers)
	FullHash  string // the full hash field (salt + hash, used for verification)
}

// ParseShadow opens a shadow file and returns the entry for username.
func ParseShadow(path, username string) (*ShadowEntry, error) {
	// Shadow format: user:$id$salt$hash:...
	// We read the file as plain text (caller must have permissions).
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}
		if parts[0] != username {
			continue
		}
		return parseShadowHash(username, parts[1])
	}
	return nil, fmt.Errorf("user %q not found in %s", username, path)
}

func parseShadowHash(username, hashField string) (*ShadowEntry, error) {
	// hashField examples:
	//   $y$j9T$...$...          yescrypt
	//   $2b$12$...$...          bcrypt
	//   $6$salt$hash            SHA-512
	//   $5$salt$hash            SHA-256
	//   $1$salt$hash            MD5
	if !strings.HasPrefix(hashField, "$") {
		return nil, fmt.Errorf("unrecognised hash format for user %s", username)
	}
	parts := strings.SplitN(hashField[1:], "$", 3)
	if len(parts) < 1 {
		return nil, fmt.Errorf("cannot parse hash field for user %s", username)
	}
	id := parts[0]
	var algo string
	switch id {
	case "y":
		algo = "yescrypt"
	case "2b", "2a", "2y":
		algo = "bcrypt"
	case "6":
		algo = "sha512"
	case "5":
		algo = "sha256"
	case "1":
		algo = "md5"
	default:
		return nil, fmt.Errorf("unsupported algorithm id %q", id)
	}

	// The "salt" we store is the full prefix that crypt() needs, i.e.
	// everything up to (but not including) the final hash segment.
	// For SHA-512/256/MD5: $id$salt$
	// For bcrypt: $2b$cost$salt (22 chars)
	// For yescrypt: $y$params$salt$
	// We store the entire hashField as FullHash and let the verify function
	// use the appropriate library call.
	salt := extractSalt(id, hashField)

	return &ShadowEntry{
		Username:  username,
		Algorithm: algo,
		Salt:      salt,
		FullHash:  hashField,
	}, nil
}

// extractSalt returns the salt string suitable for passing to crypt/bcrypt.
func extractSalt(id, hashField string) string {
	switch id {
	case "2b", "2a", "2y":
		// bcrypt: entire hashField minus the final hash portion
		// Format: $2b$cost$<22-char-salt><31-char-hash>
		// bcrypt.GenerateFromPassword ignores the salt argument; we store full hash.
		return hashField
	default:
		// For yescrypt, sha512, sha256, md5:
		// strip the trailing $hash segment — everything up to and including the
		// last-but-one $ is the salt prefix.
		last := strings.LastIndex(hashField, "$")
		if last <= 0 {
			return hashField
		}
		return hashField[:last+1] // e.g. "$6$somesalt$"
	}
}

// readFile reads a whole file into a string.
func readFile(path string) (string, error) {
	f, err := openFile(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var sb strings.Builder
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sb.WriteString(sc.Text())
		sb.WriteByte('\n')
	}
	return sb.String(), sc.Err()
}
