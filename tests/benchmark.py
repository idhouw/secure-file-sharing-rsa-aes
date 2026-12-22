"""Performance benchmark (in memory, no disk I/O). Run: python tests/benchmark.py"""
import csv
import hashlib
import os
import statistics
import tempfile
import time

from common import ROOT, environment

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import keystore
from envelope import open_package, seal

REPEATS = 30
SIZES = [("1 KiB", 2 ** 10), ("64 KiB", 2 ** 16), ("1 MiB", 2 ** 20), ("10 MiB", 10 * 2 ** 20), ("100 MiB", 100 * 2 ** 20)]
RECIPIENTS = [1, 5, 10, 50]
PASSPHRASE = "benchmark-only-passphrase"


def measure(action, repeats=REPEATS):
    """Median and interquartile range in milliseconds, after one warm-up run."""
    action()
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        action()
        times.append((time.perf_counter() - start) * 1000)
    q1, median, q3 = statistics.quantiles(times, n=4)
    return median, q3 - q1


def main():
    rows = []

    def add(group, case, operation, result, extra=""):
        rows.append([group, case, operation, f"{result[0]:.3f}", f"{result[1]:.3f}", extra])
        print(rows[-1], flush=True)

    with tempfile.TemporaryDirectory() as home:
        counter = iter(range(1000))
        add("keys", "identity", "create", measure(lambda: keystore.create(home, f"u{next(counter)}", PASSPHRASE), 10))
        add("keys", "identity", "unlock", measure(lambda: keystore.load_private(home, "u0", PASSPHRASE), 10))
        sender = keystore.load_private(home, "u0", PASSPHRASE)
        receiver = keystore.load_private(home, "u1", PASSPHRASE)

    for label, size in SIZES:
        data, key, nonce = os.urandom(size), os.urandom(32), os.urandom(12)
        package = seal(data, "f.bin", sender, [receiver.public])
        # A fixed nonce is acceptable only here: the output of this timing run is thrown away.
        for operation, action in (
            ("gcm_only", lambda: AESGCM(key).encrypt(nonce, data, None)),
            ("sha256_only", lambda: hashlib.sha256(data).digest()),
            ("seal", lambda: seal(data, "f.bin", sender, [receiver.public])),
            ("open", lambda: open_package(package, receiver, sender.public)),
        ):
            result = measure(action)
            add("size", label, operation, result, f"{size / 2 ** 20 / (result[0] / 1000):.1f}")

    others = [keystore.PublicIdentity(rsa.generate_private_key(65537, keystore.KEY_BITS).public_key(), receiver.public.sig)
              for _ in range(max(RECIPIENTS) - 1)]
    data = os.urandom(2 ** 20)
    for count in RECIPIENTS:
        group = [receiver.public] + others[:count - 1]
        package = seal(data, "f.bin", sender, group)
        overhead = str(len(package) - len(data))
        add("recipients", str(count), "seal", measure(lambda: seal(data, "f.bin", sender, group)), overhead)
        add("recipients", str(count), "open", measure(lambda: open_package(package, receiver, sender.public)), overhead)

    out = ROOT / "results"
    with open(out / "benchmark.csv", "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["group", "case", "operation", "median_ms", "iqr_ms", "MiB_per_s_or_overhead_bytes"])
        writer.writerows(rows)
    (out / "environment.txt").write_text("\n".join(environment() + [f"Repetitions: {REPEATS} (key operations: 10)"]) + "\n")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.family": "serif", "font.size": 8})
    figure, axis = plt.subplots(figsize=(3.4, 2.1))
    for operation, label, marker in (("gcm_only", "AES-256-GCM only", "o"), ("sha256_only", "SHA-256 only", "x"),
                                     ("seal", "Share (encrypt + sign)", "s"),
                                     ("open", "Receive (verify + decrypt)", "^")):
        values = [float(r[5]) for r in rows if r[0] == "size" and r[2] == operation]
        axis.plot([s[0] for s in SIZES], values, marker=marker, label=label, linewidth=1, markersize=3.5)
    axis.set_yscale("log")
    axis.set_ylabel("Throughput (MiB/s, log scale)")
    axis.set_xlabel("File size")
    axis.grid(alpha=0.3)
    axis.legend(fontsize=7, frameon=False)
    figure.tight_layout()
    figure.savefig(out / "throughput.png", dpi=300)


if __name__ == "__main__":
    main()
