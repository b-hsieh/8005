# pwcrack – Distributed Password Cracking System

A controller/multi-worker distributed password cracking system written in Go,
satisfying the full UNIX shadow password cracking assignment spec.

---

## Architecture

```
controller (Host A)           workers (Host B, C, …)
─────────────────────         ────────────────────────────
ParseShadow()                 Register → receive JobParams
WorkAllocator (global)        Pull WorkUnit
HeartbeatLoop (sender)  ←→   HeartbeatReq / Heartbeat
CheckpointReceiver      ←    CheckpointPayload (every K attempts)
CrashDetector           →    reclaimDead() + pendingQueue
GlobalStop              →    MsgStop
```

### Protocol
Newline-delimited JSON over TCP.  Every message is an `Envelope{Type, Payload}`.

### Search space
79-char charset, 3-char passwords → 79³ = 493 039 candidates.
Linear index ↔ password string via `IndexToPassword` / `PasswordToIndex`.

### Intra-worker parallelism
Dynamic partitioning with a shared `atomic.Int64` work cursor.
Each goroutine atomically claims a batch of 64 candidates.

---

## Supported Algorithms

| Shadow ID | Algorithm | Implementation |
|-----------|-----------|----------------|
| `$y$`     | yescrypt  | system `crypt_r()` via cgo |
| `$2b$`    | bcrypt    | `golang.org/x/crypto/bcrypt` + `crypt_r` verify |
| `$6$`     | SHA-512   | native Go + sha-crypt |
| `$5$`     | SHA-256   | native Go + sha-crypt |
| `$1$`     | MD5       | native Go + sha-crypt |

> **Note:** yescrypt requires `libxcrypt-dev` on the host.
> Install with: `sudo apt install libxcrypt-dev`

---

## Build

### Linux
Requires `libxcrypt-dev` for yescrypt support:
```bash
sudo apt install libxcrypt-dev
cd pwcrack && go mod tidy
CGO_ENABLED=1 go build -o bin/controller ./controller
CGO_ENABLED=1 go build -o bin/worker     ./worker
```

### Windows
Yescrypt is not supported on Windows (requires Linux's libxcrypt).
All other algorithms (bcrypt, SHA-512, SHA-256, MD5) work natively.
```powershell
cd pwcrack; go mod tidy
go build -o bin\controller.exe .\controller
go build -o bin\worker.exe     .\worker
```

### Cross-compile from Linux → Windows
```bash
GOOS=windows GOARCH=amd64 go build -o bin/controller.exe ./controller
GOOS=windows GOARCH=amd64 go build -o bin/worker.exe     ./worker
```

---

## Usage

### Controller
```bash
./bin/controller \
  -f /etc/shadow \
  -u alice \
  -p 9000 \
  -b 5 \          # heartbeat every 5 s
  -c 10000 \      # 10 000 candidates per work unit
  -k 5000         # checkpoint every 5 000 attempts
```

### Worker (run on each host)
```bash
./bin/worker \
  -c controller.host \
  -p 9000 \
  -t 7             # threads (e.g. nCPU - 1)
```

---

## Experiments

Recommended thread count: `t = nCPU - 1`

| Workers | Expected speedup (Amdahl, serial≈5%) |
|---------|--------------------------------------|
| 1       | 1×                                   |
| 2       | ~1.85×                               |
| 3       | ~2.6×                                |
| 5       | ~3.9×                                |
| 10      | ~6.3×                                |

Measure with multiple trials per (algorithm, worker-count) and report
mean ± std-dev as required by the spec.

---

## Fault Recovery

1. Controller sends heartbeat requests every `N` seconds.
2. If a worker misses `3×N` seconds of heartbeats its TCP connection is closed.
3. `handleCrash` calls `reclaimDead`, which reads the last checkpoint progress
   for each in-flight unit and re-queues the **untested tail** into
   `pendingQueue`.
4. A recovering worker that restarts reads `worker_<pid>.checkpoint` and
   sends a `WORK_REQ`; the controller assigns it one of the recovered units.
   The worker resumes from the checkpointed offset within that unit.

---

## Message Reference

| Type            | Direction        | Key Fields |
|-----------------|-----------------|------------|
| `REGISTER`      | W → C           | worker_id, threads |
| `JOB_PARAMS`    | C → W           | algorithm, salt, hash, chunk_size, heartbeat_interval, checkpoint_interval |
| `WORK_REQ`      | W → C           | — |
| `WORK_UNIT`     | C → W           | unit_id, start_idx, end_idx |
| `DONE`          | W → C           | worker_id, unit_id |
| `FOUND`         | W → C           | password, index, worker_id |
| `HEARTBEAT_REQ` | C → W           | — |
| `HEARTBEAT`     | W → C           | delta_tested, total_tested, threads_active, current_rate, current_unit_id |
| `CHECKPOINT`    | W → C           | worker_id, unit_id, progress |
| `ACK`           | C → W           | — |
| `STOP`          | C → W           | found, password? |
| `NO_WORK`       | C → W           | — |
