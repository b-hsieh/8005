// worker – distributed password cracking worker.
//
// Usage:
//
//	worker -c <controller_host> -p <port> -t <threads>
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"pwcrack/common"
)

// ---------------------------------------------------------------------------
// Worker state
// ---------------------------------------------------------------------------

type worker struct {
	controllerAddr string
	threads        int
	conn           net.Conn
	writerMu       sync.Mutex
	writer         *bufio.Writer
	params         common.JobParams
	workerID       string

	// recvCh is the single channel all inbound messages flow through.
	// One dedicated reader goroutine owns the bufio.Reader and pumps here.
	recvCh chan *common.Envelope

	// Current unit (written only by runLoop, read by respondHeartbeat)
	currentUnit common.WorkUnit

	// Counters (atomic for cross-goroutine access)
	totalTested  atomic.Int64
	lastHBTested atomic.Int64 // snapshot at last heartbeat
	unitTested   atomic.Int64 // candidates tested in current unit

	// Dynamic work index within current unit (for intra-worker partitioning)
	workIndex atomic.Int64

	// Timing
	tStart  time.Time
	tLastHB time.Time
}

// send serialises msgType+v and flushes to the connection under the writer lock.
func (w *worker) send(msgType common.MsgType, v interface{}) error {
	w.writerMu.Lock()
	defer w.writerMu.Unlock()
	if err := common.Send(w.writer, msgType, v); err != nil {
		return err
	}
	return w.writer.Flush()
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	var (
		controllerHost string
		port           int
		threads        int
	)
	flag.StringVar(&controllerHost, "c", "localhost", "controller hostname/IP")
	flag.IntVar(&port, "p", 9000, "controller port")
	flag.IntVar(&threads, "t", 4, "number of cracking threads")
	flag.Parse()

	hostname, _ := os.Hostname()
	workerID := fmt.Sprintf("%s:%d", hostname, os.Getpid())

	addr := fmt.Sprintf("%s:%d", controllerHost, port)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		log.Fatalf("connect to controller: %v", err)
	}
	defer conn.Close()

	w := &worker{
		controllerAddr: addr,
		threads:        threads,
		conn:           conn,
		writer:         bufio.NewWriter(conn),
		workerID:       workerID,
		recvCh:         make(chan *common.Envelope, 32),
		tStart:         time.Now(),
		tLastHB:        time.Now(),
	}

	log.Printf("[worker] %s  connecting to controller at %s  threads=%d", workerID, addr, threads)

	// Start the single reader goroutine — it is the only code that ever touches
	// the bufio.Reader, eliminating all concurrent-read races.
	reader := bufio.NewReader(conn)
	go func() {
		for {
			env, err := common.Recv(reader)
			if err != nil {
				log.Printf("[worker] reader: %v", err)
				close(w.recvCh)
				return
			}
			w.recvCh <- env
		}
	}()

	// Register
	if err := w.send(common.MsgRegister, common.RegisterPayload{
		WorkerID: workerID,
		Threads:  threads,
	}); err != nil {
		log.Fatalf("register: %v", err)
	}

	// Receive job params – first message on recvCh
	env, ok := <-w.recvCh
	if !ok || env.Type != common.MsgJobParams {
		log.Fatalf("expected JOB_PARAMS, got %v", env)
	}
	if err := common.Decode(env, &w.params); err != nil {
		log.Fatalf("decode job params: %v", err)
	}
	log.Printf("[worker] job: algo=%s chunk=%d hb=%ds checkpoint=%d",
		w.params.Algorithm, w.params.ChunkSize,
		w.params.HeartbeatInterval, w.params.CheckpointInterval)

	w.runLoop()

	log.Printf("[worker] %s exiting  total_tested=%d  elapsed=%.3fs",
		workerID, w.totalTested.Load(), time.Since(w.tStart).Seconds())
}

// ---------------------------------------------------------------------------
// Main work loop
// ---------------------------------------------------------------------------

func (w *worker) runLoop() {
	for {
		// Request work
		if err := w.send(common.MsgWorkReq, nil); err != nil {
			log.Printf("[worker] work request failed: %v", err)
			return
		}

		// Wait for the next message from the reader goroutine.
		env, ok := <-w.recvCh
		if !ok {
			log.Printf("[worker] connection closed")
			return
		}

		switch env.Type {
		case common.MsgStop:
			var sp common.StopPayload
			_ = common.Decode(env, &sp)
			if sp.Found {
				log.Printf("[worker] received STOP – password found: %q", sp.Password)
			} else {
				log.Printf("[worker] received STOP – search exhausted")
			}
			return

		case common.MsgNoWork:
			log.Printf("[worker] no more work available, waiting...")
			time.Sleep(2 * time.Second)
			continue

		case common.MsgWorkUnit:
			var unit common.WorkUnit
			if err := common.Decode(env, &unit); err != nil {
				log.Printf("[worker] decode work unit: %v", err)
				return
			}

			log.Printf("[worker] received unit %d  [%d, %d)", unit.UnitID, unit.StartIdx, unit.EndIdx)

			w.currentUnit = unit
			w.unitTested.Store(0)

			found, pw := w.crackUnit(unit)

			if found {
				log.Printf("[worker] FOUND password: %q", pw)
				idx := common.PasswordToIndex(pw)
				_ = w.send(common.MsgFound, common.FoundPayload{
					Password: pw,
					Index:    idx,
					WorkerID: w.workerID,
				})
				return
			}

			// Report unit done
			_ = w.send(common.MsgDone, common.DonePayload{
				WorkerID: w.workerID,
				UnitID:   unit.UnitID,
			})

		case common.MsgHeartbeatReq:
			// Heartbeat arrived between units — respond immediately and loop.
			w.respondHeartbeat()

		case common.MsgAck:
			// Checkpoint ACK between units — ignore.
		}
	}
}

// ---------------------------------------------------------------------------
// Crack a single work unit with T threads (dynamic partitioning)
// ---------------------------------------------------------------------------

func (w *worker) crackUnit(unit common.WorkUnit) (bool, string) {
	w.workIndex.Store(unit.StartIdx)

	type result struct {
		found bool
		pw    string
	}
	resultCh := make(chan result, 1)
	stopCh := make(chan struct{})

	var wg sync.WaitGroup

	// Checkpoint goroutine – fires every CheckpointInterval candidates tested.
	checkpointInterval := w.params.CheckpointInterval
	if checkpointInterval <= 0 {
		checkpointInterval = w.params.ChunkSize
	}
	var lastCheckpoint atomic.Int64
	go func() {
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			progress := w.unitTested.Load()
			last := lastCheckpoint.Load()
			if progress-last >= checkpointInterval {
				if lastCheckpoint.CompareAndSwap(last, progress) {
					_ = w.send(common.MsgCheckpoint, common.CheckpointPayload{
						WorkerID: w.workerID,
						UnitID:   unit.UnitID,
						Progress: progress,
					})
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// Inbound message handler – drains recvCh while cracking is in progress.
	// This goroutine is the sole consumer of recvCh during crackUnit; runLoop
	// does not read from recvCh while we are here.
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case env, ok := <-w.recvCh:
				if !ok {
					return
				}
				switch env.Type {
				case common.MsgHeartbeatReq:
					w.respondHeartbeat()
				case common.MsgStop:
					var sp common.StopPayload
					_ = common.Decode(env, &sp)
					log.Printf("[worker] STOP received during crack: found=%v pw=%q", sp.Found, sp.Password)
					// Signal cracking goroutines to stop.
					select {
					case <-stopCh:
					default:
						close(stopCh)
					}
				case common.MsgAck:
					// checkpoint ack – nothing to do
				}
			}
		}
	}()

	// Launch T cracking goroutines.
	for t := 0; t < w.threads; t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			const batchSize = 64
			for {
				select {
				case <-stopCh:
					return
				default:
				}

				start := w.workIndex.Add(batchSize) - batchSize
				if start >= unit.EndIdx {
					return
				}
				end := start + batchSize
				if end > unit.EndIdx {
					end = unit.EndIdx
				}

				for idx := start; idx < end; idx++ {
					candidate := common.IndexToPassword(idx)
					if common.Verify(w.params.Algorithm, w.params.Salt, w.params.Hash, candidate) {
						select {
						case resultCh <- result{true, candidate}:
							close(stopCh)
						default:
						}
						return
					}
					w.totalTested.Add(1)
					w.unitTested.Add(1)
				}
			}
		}()
	}

	// Close stopCh once all cracking goroutines finish naturally.
	go func() {
		wg.Wait()
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	}()

	<-stopCh

	select {
	case r := <-resultCh:
		return r.found, r.pw
	default:
		return false, ""
	}
}

func (w *worker) respondHeartbeat() {
	now := time.Now()
	currentTotal := w.totalTested.Load()
	lastTotal := w.lastHBTested.Swap(currentTotal)
	delta := currentTotal - lastTotal
	elapsed := now.Sub(w.tLastHB).Seconds()
	w.tLastHB = now
	var rate float64
	if elapsed > 0 {
		rate = float64(delta) / elapsed
	}
	_ = w.send(common.MsgHeartbeat, common.HeartbeatPayload{
		WorkerID:      w.workerID,
		DeltaTested:   delta,
		TotalTested:   currentTotal,
		ThreadsActive: w.threads,
		CurrentRate:   rate,
		CurrentUnitID: w.currentUnit.UnitID,
	})
}


var _ = fmt.Println
