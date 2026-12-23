"""Shor's algorithm, simulated: measurement statistics and the cost of simulating it.

Top panel: outcomes of the order-finding circuit for a = 7, n = 15 (order 4),
which can only be multiples of Q/r. Bottom panel: time of one simulated circuit
run against the bit length of n, which grows like Q = 2^(2L) since the
simulation stores every amplitude. The CSV also records a full factorisation of
each modulus.
"""

import random
from collections import Counter
from statistics import median
from time import perf_counter

import matplotlib.pyplot as plt

from experiments.common import BLUE, MUTED, save_csv, save_figure
from rsalab.attacks.shor import measure_period_register, shor

# Example of the textbook: 7 has order 4 modulo 15, and Q = 2^8 = 256.
HISTOGRAM_A, HISTOGRAM_N = 7, 15
HISTOGRAM_SAMPLES = 1000
# One semiprime p*q of each bit length up to the simulation limit (10 bits).
SEMIPRIMES = (15, 21, 55, 91, 143, 323, 899)
TIMING_A = 2  # coprime to every odd modulus above
RUNS = 5
SEED = 2026


def main() -> None:
    rng = random.Random(SEED)
    counts = Counter(
        measure_period_register(HISTOGRAM_A, HISTOGRAM_N, rng)[0]
        for _ in range(HISTOGRAM_SAMPLES)
    )
    print("7 mod 15, outcomes:", dict(sorted(counts.items())))

    rows = []
    for n in SEMIPRIMES:
        times = []
        for _ in range(RUNS):
            start = perf_counter()
            measure_period_register(TIMING_A, n, rng)
            times.append(perf_counter() - start)
        factorisation = shor(n, seed=SEED)
        p, q_factor = factorisation.factors
        rows.append(
            {
                "n": n,
                "bits": n.bit_length(),
                "q_log2": 2 * n.bit_length(),
                "p": p,
                "q": q_factor,
                "tries": factorisation.iterations,
                "median_circuit_seconds": median(times),
                "median_circuit_ms_text": f"{median(times) * 1000:.1f}",
            }
        )
        print(rows[-1])
    save_csv("shor", rows)

    figure, (top, bottom) = plt.subplots(2, 1, figsize=(9, 8))
    outcomes = sorted(counts)
    top.bar(outcomes, [counts[y] for y in outcomes], width=6, color=BLUE)
    top.set_xlim(-8, 2 ** (2 * HISTOGRAM_N.bit_length()))
    top.set_xticks(range(0, 257, 64))
    top.set_xlabel("Mesure y du premier registre (Q = 256)")
    top.set_ylabel("Occurrences")
    top.set_title("Shor, a = 7, n = 15 : les mesures tombent sur les multiples de Q/r = 64")

    bits = [r["bits"] for r in rows]
    bottom.plot(bits, [r["median_circuit_seconds"] for r in rows], "o-", color=BLUE, label="Mesure")
    last = rows[-1]  # anchor on the largest n, where fixed overheads no longer dominate
    bottom.plot(
        bits,
        [last["median_circuit_seconds"] * 4.0 ** (b - last["bits"]) for b in bits],
        "--",
        color=MUTED,
        label="×4 par bit (Q = 2^(2L) amplitudes)",
    )
    bottom.set_yscale("log")
    bottom.set_xlabel("Taille de n (bits)")
    bottom.set_ylabel("Temps d'un circuit simulé (s)")
    bottom.set_title("Simuler le circuit coûte exponentiellement cher")
    bottom.legend()
    figure.tight_layout()
    save_figure("shor", figure)


if __name__ == "__main__":
    main()
