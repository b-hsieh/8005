#!/usr/bin/env python3
"""Parse benchmark logs and generate performance graphs."""

import re
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np

ALGOS = {
    "bcrypt_bench":   "bcrypt (cost 4)",
    "sha512_bench":   "SHA-512",
    "sha256_bench":   "SHA-256",
    "md5_bench":      "MD5",
}
THREAD_COUNTS = [1, 2, 3, 4, 5]
LOG_BASE = "logs"
OUT_DIR = "graphs"
os.makedirs(OUT_DIR, exist_ok=True)

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_elapsed(logdir, workers=3):
    """Return mean elapsed time (s) across all worker logs in logdir."""
    times = []
    for w in range(1, workers + 1):
        path = os.path.join(logdir, f"worker_{w}.log")
        if not os.path.exists(path):
            continue
        with open(path) as f:
            for line in f:
                m = re.search(r"elapsed=([0-9.]+)s", line)
                if m:
                    times.append(float(m.group(1)))
                    break
    return min(times) if times else None   # min = wall time to first exit

def parse_rate(logdir, workers=3):
    """Return total candidate rate (candidates/sec) from last heartbeat of each worker."""
    total_rate = 0.0
    for w in range(1, workers + 1):
        path = os.path.join(logdir, f"worker_{w}.log")
        if not os.path.exists(path):
            continue
        # Use total_tested / elapsed as a robust rate
        with open(path) as f:
            content = f.read()
        tm = re.search(r"total_tested=(\d+)", content)
        em = re.search(r"elapsed=([0-9.]+)s", content)
        if tm and em:
            t, e = int(tm.group(1)), float(em.group(1))
            if e > 0:
                total_rate += t / e
    return total_rate

def collect():
    data = {}   # data[algo_key][threads] = {elapsed, rate}
    for algo_key in ALGOS:
        data[algo_key] = {}
        for t in THREAD_COUNTS:
            logdir = os.path.join(LOG_BASE, algo_key, f"threads_{t}")
            if not os.path.isdir(logdir):
                continue
            elapsed = parse_elapsed(logdir)
            rate    = parse_rate(logdir)
            if elapsed is not None:
                data[algo_key][t] = {"elapsed": elapsed, "rate": rate}
    return data

# ---------------------------------------------------------------------------
# Plots
# ---------------------------------------------------------------------------

COLORS = ["#4c72b0", "#dd8452", "#55a868", "#c44e52", "#8172b2"]

def plot_elapsed_by_threads(data):
    """Line chart: elapsed time vs thread count, one line per algorithm."""
    fig, ax = plt.subplots(figsize=(9, 5))
    for i, (algo_key, label) in enumerate(ALGOS.items()):
        xs = sorted(t for t in data[algo_key])
        ys = [data[algo_key][t]["elapsed"] for t in xs]
        if xs:
            ax.plot(xs, ys, marker="o", label=label, color=COLORS[i], linewidth=2)
    ax.set_xlabel("Threads per worker")
    ax.set_ylabel("Elapsed time (s)")
    ax.set_title("Crack time vs threads per worker\n(3 workers, password = \"9?9\", idx 393244)")
    ax.set_xticks(THREAD_COUNTS)
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "elapsed_vs_threads.png"), dpi=150)
    plt.close(fig)
    print("Saved elapsed_vs_threads.png")

def plot_elapsed_by_threads_no_yescrypt(data):
    """Same but without yescrypt so slower algorithms are visible."""
    fig, ax = plt.subplots(figsize=(9, 5))
    skip = {"yescrypt_user"}
    filtered = {k: v for k, v in ALGOS.items() if k not in skip}
    for i, (algo_key, label) in enumerate(filtered.items()):
        xs = sorted(t for t in data[algo_key])
        ys = [data[algo_key][t]["elapsed"] for t in xs]
        if xs:
            ax.plot(xs, ys, marker="o", label=label, color=COLORS[i+1], linewidth=2)
    ax.set_xlabel("Threads per worker")
    ax.set_ylabel("Elapsed time (s)")
    ax.set_title("Crack time vs threads per worker – fast algorithms\n(3 workers, password = \"9?9\", idx 393244)")
    ax.set_xticks(THREAD_COUNTS)
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "elapsed_vs_threads_fast.png"), dpi=150)
    plt.close(fig)
    print("Saved elapsed_vs_threads_fast.png")

def plot_rate_by_threads(data):
    """Line chart: total candidate rate vs threads."""
    fig, ax = plt.subplots(figsize=(9, 5))
    for i, (algo_key, label) in enumerate(ALGOS.items()):
        xs = sorted(t for t in data[algo_key])
        ys = [data[algo_key][t]["rate"] for t in xs]
        if xs:
            ax.plot(xs, ys, marker="s", label=label, color=COLORS[i], linewidth=2)
    ax.set_xlabel("Threads per worker")
    ax.set_ylabel("Total candidates / sec (all workers)")
    ax.set_title("Aggregate cracking rate vs threads per worker\n(3 workers)")
    ax.set_xticks(THREAD_COUNTS)
    ax.yaxis.set_major_formatter(ticker.FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "rate_vs_threads.png"), dpi=150)
    plt.close(fig)
    print("Saved rate_vs_threads.png")

def plot_algo_comparison(data, threads=3):
    """Bar chart: elapsed time per algorithm at a fixed thread count."""
    labels, elapsed, rates = [], [], []
    for algo_key, label in ALGOS.items():
        if threads in data[algo_key]:
            labels.append(label)
            elapsed.append(data[algo_key][threads]["elapsed"])
            rates.append(data[algo_key][threads]["rate"])

    x = np.arange(len(labels))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))

    bars = ax1.bar(x, elapsed, color=COLORS[:len(labels)], edgecolor="white", width=0.55)
    ax1.set_xticks(x); ax1.set_xticklabels(labels, rotation=15, ha="right")
    ax1.set_ylabel("Elapsed time (s)")
    ax1.set_title(f"Crack time per algorithm\n({threads} threads/worker, 3 workers)")
    ax1.grid(True, axis="y", alpha=0.3)
    for bar, val in zip(bars, elapsed):
        ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.02,
                 f"{val:.2f}s", ha="center", va="bottom", fontsize=9)

    bars2 = ax2.bar(x, rates, color=COLORS[:len(labels)], edgecolor="white", width=0.55)
    ax2.set_xticks(x); ax2.set_xticklabels(labels, rotation=15, ha="right")
    ax2.set_ylabel("Candidates / sec")
    ax2.set_title(f"Aggregate rate per algorithm\n({threads} threads/worker, 3 workers)")
    ax2.yaxis.set_major_formatter(ticker.FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax2.grid(True, axis="y", alpha=0.3)
    for bar, val in zip(bars2, rates):
        ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + max(rates)*0.01,
                 f"{val:,.0f}", ha="center", va="bottom", fontsize=8)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, f"algo_comparison_t{threads}.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"Saved algo_comparison_t{threads}.png")

def plot_speedup(data):
    """Line chart: speedup (relative to 1 thread) vs threads per algorithm."""
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.plot(THREAD_COUNTS, THREAD_COUNTS, "k--", alpha=0.3, label="ideal linear")
    for i, (algo_key, label) in enumerate(ALGOS.items()):
        if 1 not in data[algo_key]:
            continue
        base = data[algo_key][1]["elapsed"]
        xs = sorted(t for t in data[algo_key])
        ys = [base / data[algo_key][t]["elapsed"] for t in xs]
        ax.plot(xs, ys, marker="o", label=label, color=COLORS[i], linewidth=2)
    ax.set_xlabel("Threads per worker")
    ax.set_ylabel("Speedup (×) relative to 1 thread")
    ax.set_title("Speedup vs threads per worker\n(3 workers)")
    ax.set_xticks(THREAD_COUNTS)
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "speedup_vs_threads.png"), dpi=150)
    plt.close(fig)
    print("Saved speedup_vs_threads.png")

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    data = collect()

    # Print summary table
    print(f"\n{'Algorithm':<22} {'Threads':<9} {'Elapsed (s)':<14} {'Rate (c/s)'}")
    print("-" * 60)
    for algo_key, label in ALGOS.items():
        for t in THREAD_COUNTS:
            if t in data[algo_key]:
                d = data[algo_key][t]
                print(f"{label:<22} {t:<9} {d['elapsed']:<14.3f} {d['rate']:,.0f}")
        print()

    plot_elapsed_by_threads(data)
    plot_rate_by_threads(data)
    plot_algo_comparison(data, threads=3)
    plot_algo_comparison(data, threads=5)
    plot_speedup(data)
    print(f"\nAll graphs saved to ./{OUT_DIR}/")
