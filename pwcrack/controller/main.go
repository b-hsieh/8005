// controller – distributed password cracking controller.
//
// Usage:
//   controller -f <shadow_file> -u <username> -p <port>
//              -b <heartbeat_seconds> -c <chunk_size> -k <checkpoint_attempts>
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"pwcrack/common"
)

// ---------------------------------------------------------------------------
// Timing bookmarks
// ---------------------------------------------------------------------------

var (
	tStart     time.Time
	tParsed    time.Time
	tListening time.Time
)

// ---------------------------------------------------------------------------
// Work allocator
// ---------------------------------------------------------------------------

// workAllocator hands out disjoint [start,end) slices of the search space.
// It also tracks in-flight units so they can be re-issued on worker failure.
// The search space is unbounded: next() always returns a new chunk.
type workAllocator struct {
	mu         sync.Mutex
	nextIdx    int64
	chunkSize  int64
	inFlight   map[int64]*inFlightUnit // unitID → unit
	nextUnitID int64
}

type inFlightUnit struct {
	unit     common.WorkUnit
	workerID string
	issuedAt time.Time
	progress int64 // last reported candidates tested within this unit (from checkpoints)
}

func newAllocator(chunkSize int64) *workAllocator {
	return &workAllocator{
		chunkSize: chunkSize,
		inFlight:  make(map[int64]*inFlightUnit),
	}
}

// next returns the next work unit. The search space is unbounded so this
// always succeeds.
func (a *workAllocator) next(workerID string) common.WorkUnit {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := common.WorkUnit{
		UnitID:   a.nextUnitID,
		StartIdx: a.nextIdx,
		EndIdx:   a.nextIdx + a.chunkSize,
	}
	a.nextUnitID++
	a.nextIdx += a.chunkSize
	a.inFlight[u.UnitID] = &inFlightUnit{unit: u, workerID: workerID, issuedAt: time.Now()}
	return u
}

// complete marks a unit as finished (either found or exhausted).
func (a *workAllocator) complete(unitID int64) {
	a.mu.Lock()
	delete(a.inFlight, unitID)
	a.mu.Unlock()
}

// updateProgress records the latest checkpoint progress for a unit so that
// if the worker dies, only the untested tail needs to be reassigned.
func (a *workAllocator) updateProgress(unitID, progress int64) {
	a.mu.Lock()
	if u, ok := a.inFlight[unitID]; ok {
		u.progress = progress
	}
	a.mu.Unlock()
}

// reclaimDead removes all in-flight units owned by workerID and re-queues the
// untested tail of each unit.  The tail starts at StartIdx + last_checkpoint_progress,
// so candidates already confirmed tested by the worker are not retried.
// If no checkpoint was received the full unit is re-queued from StartIdx.
func (a *workAllocator) reclaimDead(workerID string) []common.WorkUnit {
	a.mu.Lock()
	defer a.mu.Unlock()
	var recovered []common.WorkUnit
	for id, u := range a.inFlight {
		if u.workerID != workerID {
			continue
		}
		resumeIdx := u.unit.StartIdx + u.progress
		if resumeIdx < u.unit.EndIdx {
			recovered = append(recovered, common.WorkUnit{
				StartIdx: resumeIdx,
				EndIdx:   u.unit.EndIdx,
			})
		}
		delete(a.inFlight, id)
	}
	return recovered
}

// pendingQueue holds recovered units waiting to be re-issued.
type pendingQueue struct {
	mu    sync.Mutex
	units []common.WorkUnit
}

func (q *pendingQueue) push(us []common.WorkUnit) {
	q.mu.Lock()
	q.units = append(us, q.units...) // prepend: recovered units served before new ones
	q.mu.Unlock()
}

func (q *pendingQueue) pop() (common.WorkUnit, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.units) == 0 {
		return common.WorkUnit{}, false
	}
	u := q.units[0]
	q.units = q.units[1:]
	return u, true
}

// ---------------------------------------------------------------------------
// Worker session
// ---------------------------------------------------------------------------

type workerSession struct {
	id        string
	conn      net.Conn
	writer    *bufio.Writer
	reader    *bufio.Reader
	mu        sync.Mutex
	lastHB    time.Time
	alive     bool
	threads   int
}

func (ws *workerSession) send(msgType common.MsgType, v interface{}) error {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return common.Send(ws.writer, msgType, v)
}

// ---------------------------------------------------------------------------
// Controller state
// ---------------------------------------------------------------------------

type controller struct {
	// Config
	shadowFile         string
	username           string
	port               int
	heartbeatInterval  time.Duration
	chunkSize          int64
	checkpointInterval int64

	// Job
	entry *common.ShadowEntry

	// Workers
	workersMu sync.RWMutex
	workers   map[string]*workerSession

	// Work
	alloc   *workAllocator
	pending *pendingQueue

	// Result
	found         atomic.Bool
	foundPassword string
	foundMu       sync.Mutex

	// Timing
	tDispatch time.Time
	tFound    time.Time

	// Stats
	totalTested atomic.Int64
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	var (
		shadowFile         string
		username           string
		port               int
		heartbeatSeconds   int
		chunkSize          int64
		checkpointInterval int64
	)
	flag.StringVar(&shadowFile, "f", "", "path to shadow file")
	flag.StringVar(&username, "u", "", "username to crack")
	flag.IntVar(&port, "p", 9000, "listen port")
	flag.IntVar(&heartbeatSeconds, "b", 5, "heartbeat interval in seconds")
	flag.Int64Var(&chunkSize, "c", 10000, "chunk size (candidates per work unit)")
	flag.Int64Var(&checkpointInterval, "k", 5000, "checkpoint interval (candidates)")
	flag.Parse()

	if shadowFile == "" || username == "" {
		flag.Usage()
		log.Fatal("must specify -f and -u")
	}

	tStart = time.Now()

	log.Printf("[controller] parsing shadow file %s for user %s", shadowFile, username)
	entry, err := common.ParseShadow(shadowFile, username)
	if err != nil {
		log.Fatalf("shadow parse error: %v", err)
	}
	tParsed = time.Now()
	log.Printf("[controller] algorithm=%s  parse_time=%.3fs",
		entry.Algorithm, tParsed.Sub(tStart).Seconds())

	c := &controller{
		shadowFile:         shadowFile,
		username:           username,
		port:               port,
		heartbeatInterval:  time.Duration(heartbeatSeconds) * time.Second,
		chunkSize:          chunkSize,
		checkpointInterval: checkpointInterval,
		entry:              entry,
		workers:            make(map[string]*workerSession),
		alloc:              newAllocator(chunkSize),
		pending:            &pendingQueue{},
	}

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	tListening = time.Now()
	log.Printf("[controller] listening on :%d  (setup=%.3fs)", port,
		tListening.Sub(tStart).Seconds())

	go c.heartbeatLoop()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if c.found.Load() {
				break
			}
			log.Printf("accept error: %v", err)
			continue
		}
		go c.handleWorker(conn)
	}

	c.printReport()
}

// ---------------------------------------------------------------------------
// Worker handler
// ---------------------------------------------------------------------------

func (c *controller) handleWorker(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	// Expect REGISTER first
	env, err := common.Recv(r)
	if err != nil {
		log.Printf("register read: %v", err)
		return
	}
	if env.Type != common.MsgRegister {
		log.Printf("expected REGISTER, got %s", env.Type)
		return
	}
	var reg common.RegisterPayload
	if err := common.Decode(env, &reg); err != nil {
		log.Printf("decode register: %v", err)
		return
	}

	tDispatch := time.Now()
	log.Printf("[controller] worker registered: %s (threads=%d)  dispatch_latency=%.3fms",
		reg.WorkerID, reg.Threads, float64(tDispatch.Sub(tListening).Milliseconds()))

	ws := &workerSession{
		id:      reg.WorkerID,
		conn:    conn,
		writer:  w,
		reader:  r,
		lastHB:  time.Now(),
		alive:   true,
		threads: reg.Threads,
	}

	c.workersMu.Lock()
	c.workers[ws.id] = ws
	c.workersMu.Unlock()

	defer func() {
		c.workersMu.Lock()
		ws.alive = false
		c.workersMu.Unlock()
	}()

	// Send job params
	params := common.JobParams{
		Algorithm:          c.entry.Algorithm,
		Salt:               c.entry.Salt,
		Hash:               c.entry.FullHash,
		ChunkSize:          c.chunkSize,
		HeartbeatInterval:  int(c.heartbeatInterval.Seconds()),
		CheckpointInterval: c.checkpointInterval,
	}
	if err := common.Send(w, common.MsgJobParams, params); err != nil {
		log.Printf("send job params: %v", err)
		return
	}
	if err := w.Flush(); err != nil {
		return
	}

	// Message loop
	for {
		env, err := common.Recv(r)
		if err != nil {
			log.Printf("[controller] lost connection to %s: %v", ws.id, err)
			c.handleCrash(ws.id)
			return
		}

		switch env.Type {
		case common.MsgWorkReq:
			c.handleWorkReq(ws)

		case common.MsgFound:
			var fp common.FoundPayload
			if err := common.Decode(env, &fp); err == nil {
				c.handleFound(fp)
			}
			// Send STOP
			_ = ws.send(common.MsgStop, common.StopPayload{Found: true, Password: fp.Password})
			_ = ws.writer.Flush()
			return

		case common.MsgDone:
			var dp common.DonePayload
			if err := common.Decode(env, &dp); err == nil {
				c.alloc.complete(dp.UnitID)
			}
			// Worker sends WORK_REQ immediately after DONE; assignment happens there.

		case common.MsgHeartbeat:
			var hb common.HeartbeatPayload
			if err := common.Decode(env, &hb); err == nil {
				c.handleHeartbeat(ws, hb)
			}

		case common.MsgCheckpoint:
			var cp common.CheckpointPayload
			if err := common.Decode(env, &cp); err == nil {
				c.alloc.updateProgress(cp.UnitID, cp.Progress)
				log.Printf("[checkpoint] worker=%s unit=%d progress=%d",
					cp.WorkerID, cp.UnitID, cp.Progress)
			}
			_ = ws.send(common.MsgAck, nil)
			_ = ws.writer.Flush()
		}

		if c.found.Load() {
			_ = ws.send(common.MsgStop, common.StopPayload{Found: true, Password: c.foundPassword})
			_ = ws.writer.Flush()
			return
		}
	}
}

func (c *controller) handleWorkReq(ws *workerSession) {
	// Check found first
	if c.found.Load() {
		c.foundMu.Lock()
		pw := c.foundPassword
		c.foundMu.Unlock()
		_ = ws.send(common.MsgStop, common.StopPayload{Found: true, Password: pw})
		_ = ws.writer.Flush()
		return
	}

	// Recovered units first
	if u, ok := c.pending.pop(); ok {
		u2 := u
		u2.UnitID = c.alloc.nextUnitID
		c.alloc.mu.Lock()
		c.alloc.nextUnitID++
		c.alloc.inFlight[u2.UnitID] = &inFlightUnit{unit: u2, workerID: ws.id, issuedAt: time.Now()}
		c.alloc.mu.Unlock()
		_ = ws.send(common.MsgWorkUnit, u2)
		_ = ws.writer.Flush()
		return
	}

	u := c.alloc.next(ws.id)
	_ = ws.send(common.MsgWorkUnit, u)
	_ = ws.writer.Flush()
}

func (c *controller) handleFound(fp common.FoundPayload) {
	if c.found.CompareAndSwap(false, true) {
		c.foundMu.Lock()
		c.foundPassword = fp.Password
		c.foundMu.Unlock()
		c.tFound = time.Now()
		log.Printf("[controller] *** FOUND: %q by worker %s (idx=%d) ***",
			fp.Password, fp.WorkerID, fp.Index)
		// STOP all other workers
		c.workersMu.RLock()
		for _, ws := range c.workers {
			if ws.id != fp.WorkerID && ws.alive {
				_ = ws.send(common.MsgStop, common.StopPayload{Found: true, Password: fp.Password})
				_ = ws.writer.Flush()
			}
		}
		c.workersMu.RUnlock()
	}
}

func (c *controller) handleHeartbeat(ws *workerSession, hb common.HeartbeatPayload) {
	ws.lastHB = time.Now()
	c.totalTested.Add(hb.DeltaTested)
	log.Printf("[heartbeat] worker=%s delta=%d total_approx=%d rate=%.0f/s unit=%d",
		ws.id, hb.DeltaTested, c.totalTested.Load(), hb.CurrentRate, hb.CurrentUnitID)
}

func (c *controller) handleCrash(workerID string) {
	log.Printf("[controller] reclaiming work from crashed worker %s", workerID)
	recovered := c.alloc.reclaimDead(workerID)
	if len(recovered) > 0 {
		c.pending.push(recovered)
		log.Printf("[controller] re-queued %d units from %s", len(recovered), workerID)
	}
}

// ---------------------------------------------------------------------------
// Heartbeat sender loop
// ---------------------------------------------------------------------------

func (c *controller) heartbeatLoop() {
	ticker := time.NewTicker(c.heartbeatInterval)
	defer ticker.Stop()
	deadline := c.heartbeatInterval * 3 // 3 missed = presumed dead

	for range ticker.C {
		if c.found.Load() {
			return
		}
		now := time.Now()
		c.workersMu.RLock()
		for _, ws := range c.workers {
			if !ws.alive {
				continue
			}
			// Check liveness
			if now.Sub(ws.lastHB) > deadline {
				log.Printf("[controller] worker %s missed heartbeats, presumed dead", ws.id)
				ws.conn.Close() // triggers handleWorker to call handleCrash
				continue
			}
			// Request heartbeat
			_ = ws.send(common.MsgHeartbeatReq, nil)
			_ = ws.writer.Flush()
		}
		c.workersMu.RUnlock()
	}
}

// ---------------------------------------------------------------------------
// Final report
// ---------------------------------------------------------------------------

func (c *controller) printReport() {
	tEnd := time.Now()
	fmt.Println("\n========== CONTROLLER REPORT ==========")
	fmt.Printf("Username          : %s\n", c.username)
	fmt.Printf("Algorithm         : %s\n", c.entry.Algorithm)
	fmt.Printf("Candidates tested : ~%d\n", c.alloc.nextIdx)
	fmt.Printf("Chunk size        : %d\n", c.chunkSize)
	fmt.Printf("Checkpoint intv   : %d\n", c.checkpointInterval)
	fmt.Println("--- Timing ---")
	fmt.Printf("Parse time        : %.4f s\n", tParsed.Sub(tStart).Seconds())
	fmt.Printf("Dispatch ready    : %.4f s\n", tListening.Sub(tStart).Seconds())
	if c.found.Load() {
		fmt.Printf("Found at          : %.4f s\n", c.tFound.Sub(tStart).Seconds())
		fmt.Printf("Password          : %q\n", c.foundPassword)
	} else {
		fmt.Println("Password          : NOT FOUND (search exhausted)")
	}
	fmt.Printf("Total runtime     : %.4f s\n", tEnd.Sub(tStart).Seconds())
	fmt.Printf("Total tested (≈)  : %d\n", c.totalTested.Load())
	fmt.Println("========================================")
}

// Suppress unused import
var _ = json.Marshal
