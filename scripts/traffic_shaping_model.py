#!/usr/bin/env python3
"""Synthetic slot-level model, NOT a measurement of Rust, Noise, Arti or IP.

Uses 50 ms bins, 1 s activity windows and independent seeded PRNG schedules.
The same synthetic workload is replayed against all profiles. No network I/O.
"""
import argparse
import collections
import json
import math
import random
import statistics

FRAME = 1024
PAYLOAD = FRAME - 2
OVERHEAD = 44  # existing PQ u32 length + XChaCha nonce + tag
BIN_MS = 50
WINDOW = 20
PROFILES = {
    "unshaped": None,
    "padded": None,
    "jittered": None,
    "batched": None,
    "balanced_cover": (4, 6),
    "high_cover": (2, 2),  # discretized 90–110 ms to 100 ms
    "maximum_fixed": (1, 1),
}


def workload(rng, bins):
    active = False
    messages = []
    for t in range(bins):
        if rng.random() < (0.04 if active else 0.012):
            active = not active
        if rng.random() < (0.22 if active else 0.002):
            messages.append((t, rng.randint(32, 700)))
    return messages


def simulate(messages, bins, profile, rng):
    wire = [0] * bins
    times = []
    delays = []
    queue = collections.deque()
    arrivals = collections.defaultdict(list)
    for t, size in messages:
        arrivals[t].append(size)
    bounds = PROFILES[profile]
    slot = rng.randint(*bounds) if bounds else 0
    count = 0

    def send(t, size):
        nonlocal count
        if t < bins:
            wire[t] += size
            times.append(t)
            count += 1

    for t in range(bins):
        for size in arrivals[t]:
            if profile in ("unshaped", "padded", "jittered"):
                delay = rng.randint(1, 5) if profile == "jittered" else 0
                if t + delay < bins:
                    send(t + delay, size + OVERHEAD if profile == "unshaped" else FRAME + OVERHEAD)
                    delays.append(delay * BIN_MS)
            else:
                queue.append([t, size])
        if profile == "batched" and t % 5 == 4:
            # A nonempty 250 ms window may transmit multiple records.
            while queue:
                capacity = PAYLOAD
                while queue and capacity:
                    item = queue[0]
                    take = min(item[1], capacity)
                    item[1] -= take
                    capacity -= take
                    if not item[1]:
                        delays.append((t - item[0]) * BIN_MS)
                        queue.popleft()
                send(t, FRAME + OVERHEAD)
        elif bounds and t == slot:
            capacity = PAYLOAD
            while queue and capacity:
                item = queue[0]
                take = min(item[1], capacity)
                item[1] -= take
                capacity -= take
                if not item[1]:
                    delays.append((t - item[0]) * BIN_MS)
                    queue.popleft()
            send(t, FRAME + OVERHEAD)
            slot += rng.randint(*bounds)
    return wire, sorted(times), delays, count, len(messages) - len(delays)


def corr(a, b):
    ma, mb = statistics.mean(a), statistics.mean(b)
    da, db = [x - ma for x in a], [x - mb for x in b]
    denom = math.sqrt(sum(x*x for x in da) * sum(y*y for y in db))
    return sum(x*y for x, y in zip(da, db)) / denom if denom else 0.0


def auc(labels, scores):
    # Mann–Whitney rank statistic with half credit for ties.
    sorted_pairs = sorted(zip(scores, labels))
    positives = sum(labels)
    negatives = len(labels) - positives
    if not positives or not negatives:
        return None
    win = seen_neg = 0.0
    i = 0
    while i < len(sorted_pairs):
        j = i + 1
        while j < len(sorted_pairs) and sorted_pairs[j][0] == sorted_pairs[i][0]:
            j += 1
        pos = sum(label for _, label in sorted_pairs[i:j])
        neg = j - i - pos
        win += pos * (seen_neg + 0.5 * neg)
        seen_neg += neg
        i = j
    return win / (positives * negatives)


def mutual_information(labels, observations):
    joint = collections.Counter(zip(labels, observations))
    x, y = collections.Counter(labels), collections.Counter(observations)
    n = len(labels)
    return sum(c / n * math.log2(c * n / (x[a] * y[b])) for (a, b), c in joint.items())


def one_trial(seed, seconds):
    bins = seconds * WINDOW
    messages = workload(random.Random(seed), bins)
    application = [0] * bins
    for t, size in messages:
        application[t] += size
    windows = [sum(application[t:t + WINDOW]) for t in range(0, bins, WINDOW)]
    labels = [int(x > 0) for x in windows]
    result = {}
    for i, profile in enumerate(PROFILES):
        wire, times, delays, count, unfinished = simulate(messages, bins, profile, random.Random(seed * 100 + i))
        scores = [sum(wire[t:t + WINDOW]) for t in range(0, bins, WINDOW)]
        gaps = [(b - a) * BIN_MS for a, b in zip(times, times[1:])]
        max_corr = max(abs(corr(windows[:-lag] if lag else windows, scores[lag:])) for lag in range(3))
        result[profile] = {
            "activity_auc": auc(labels, scores),
            "max_abs_window_correlation_lags_0_2s": max_corr,
            "activity_nonzero_wire_mi_bits": mutual_information(labels, [int(s > 0) for s in scores]),
            "wire_bytes_per_second": sum(wire) / seconds,
            "overhead_ratio_wire_to_application": sum(wire) / max(1, sum(application)),
            "mean_gap_ms": statistics.mean(gaps) if gaps else None,
            "gap_sd_ms": statistics.pstdev(gaps) if gaps else None,
            "mean_completion_delay_ms": statistics.mean(delays) if delays else None,
            "unfinished_messages": unfinished,
            "frames": count,
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--seconds", type=int, default=600)
    args = parser.parse_args()
    if args.trials < 1 or args.seconds < 10:
        parser.error("positive trials and at least 10 seconds required")
    trials = [one_trial(args.seed + i, args.seconds) for i in range(args.trials)]
    aggregate = {}
    for name in PROFILES:
        aggregate[name] = {}
        for metric in trials[0][name]:
            values = [trial[name][metric] for trial in trials if trial[name][metric] is not None]
            aggregate[name][metric] = {"mean": statistics.mean(values), "sd_across_trials": statistics.pstdev(values)} if values else None
    print(json.dumps({"model_only": True, "seed": args.seed, "trials": args.trials, "seconds_per_trial": args.seconds, "bin_ms": BIN_MS, "window_seconds": 1, "limitations": ["No congestion, connection churn, Tor, Noise, actual Rust execution, bounded queues, acknowledgments, CPU or battery model.", "Balanced jitter is discretized; high profile is approximated by 100 ms.", "AUC is a naive byte-volume activity score, not a trained attack or global traffic correlation test.", "Standard deviation across seeded synthetic trials is not a confidence interval or anonymity guarantee."], "profiles": aggregate}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
