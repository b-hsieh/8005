#!/usr/bin/env bash
# run_benchmarks.sh – run each algorithm with 3 workers at thread counts 1..5
# Logs saved to logs/<algo>/threads_<N>/

set -e
cd "$(dirname "$0")"

ALGOS=(md5_bench sha256_bench sha512_bench bcrypt_bench)
THREAD_COUNTS=(1 2 3 4 5)
WORKERS=3
PORT=9300

mkdir -p logs

for algo in "${ALGOS[@]}"; do
    for t in "${THREAD_COUNTS[@]}"; do
        logdir="logs/${algo}/threads_${t}"
        mkdir -p "$logdir"
        echo "---- ${algo}  threads=${t}  port=${PORT} ----"

        ./bin/controller -f test_shadow -u "$algo" -p "$PORT" \
            -b 5 -c 10000 -k 5000 \
            > "${logdir}/controller.log" 2>&1 &
        CTRL_PID=$!

        sleep 0.3
        for w in $(seq 1 $WORKERS); do
            ./bin/worker -c localhost -p "$PORT" -t "$t" \
                > "${logdir}/worker_${w}.log" 2>&1 &
        done

        # Wait for controller to exit (found or exhausted)
        wait "$CTRL_PID"
        # Give workers a moment to flush
        sleep 0.5
        PORT=$((PORT + 1))

        elapsed=$(grep "exiting" "${logdir}/worker_1.log" | grep -oP 'elapsed=\K[0-9.]+' | head -1)
        echo "  -> elapsed: ${elapsed}s"
    done
done

echo "All benchmarks complete. Logs in ./logs/"
