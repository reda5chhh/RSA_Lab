"""Pairwise versus batch GCD: time against batch size, and detection rate."""

import matplotlib.pyplot as plt

from experiments.common import BLUE, GRID, INK, ORANGE, save_csv, save_figure
from rsalab.attacks.gcd import batch_gcd, pairwise_gcd
from rsalab.core import generate_batch

BITS = 256  # small enough to keep the whole sweep under a minute
SIZES = (50, 100, 200, 400, 800, 1600, 3200)
SHARED_PRIMES = 2  # planted in every batch of the scaling sweep
# Pairwise is quadratic: beyond this many keys it dominates the whole experiment.
PAIRWISE_LIMIT = 1600
DETECTION_SIZE = 200
DETECTION_SHARED = (0, 1, 2, 5, 10, 20, 50)


def timed(method, moduli) -> tuple[float, list]:
    from time import perf_counter

    start = perf_counter()
    found = method(moduli)
    return perf_counter() - start, found


def scaling_rows() -> list[dict]:
    rows = []
    for size in SIZES:
        keys, truth = generate_batch(size, BITS, SHARED_PRIMES, seed=size)
        moduli = [k.n for k in keys]
        batch_seconds, found = timed(batch_gcd, moduli)
        assert sorted({tuple(sorted((f.index, j))) for f in found for j in f.partners}) == truth
        pairwise_seconds = (
            timed(pairwise_gcd, moduli)[0] if size <= PAIRWISE_LIMIT else None
        )
        rows.append(
            {
                "keys": size,
                "bits": BITS,
                "pairwise_seconds": pairwise_seconds,
                "batch_seconds": batch_seconds,
            }
        )
        print(rows[-1])
    return rows


def detection_rows() -> list[dict]:
    rows = []
    for shared in DETECTION_SHARED:
        keys, truth = generate_batch(DETECTION_SIZE, BITS, shared, seed=7000 + shared)
        found = batch_gcd([k.n for k in keys])
        affected = {i for pair in truth for i in pair}
        rows.append(
            {
                "keys": DETECTION_SIZE,
                "shared_primes": shared,
                "vulnerable_keys": len(affected),
                "recovered_keys": len({f.index for f in found}),
                "false_positives": len({f.index for f in found} - affected),
            }
        )
        print(rows[-1])
    return rows


def main() -> None:
    scaling, detection = scaling_rows(), detection_rows()
    save_csv("gcd_scaling", scaling)
    save_csv("gcd_detection", detection)

    figure, (left, right) = plt.subplots(1, 2, figsize=(13, 5.2))
    sizes = [r["keys"] for r in scaling]
    pairwise = [(r["keys"], r["pairwise_seconds"]) for r in scaling if r["pairwise_seconds"]]
    left.plot(*zip(*pairwise), "o-", color=ORANGE, label="Paires, $O(N^2)$")
    left.plot(sizes, [r["batch_seconds"] for r in scaling], "o-", color=BLUE,
              label="Batch GCD, $O(N\\log^2 N)$")
    last = scaling[-1]
    left.text(0.98, 0.03, f"Batch GCD : {last['batch_seconds']:.2f} s pour {last['keys']} clés",
              transform=left.transAxes, ha="right", color=INK, fontsize=13)
    left.set_xscale("log", base=2)
    left.set_yscale("log")
    left.set_xlabel("Nombre de clés N")
    left.set_ylabel("Temps (s)")
    left.set_title(f"Coût de la recherche (modules de {BITS} bits)")
    left.legend(loc="upper left")

    # Equally spaced categories: the planted counts are far from equally spaced.
    positions = range(len(detection))
    right.bar(positions, [r["vulnerable_keys"] for r in detection], 0.75,
              color=GRID, label="Clés vulnérables (plantées)")
    right.bar(positions, [r["recovered_keys"] for r in detection], 0.34,
              color=BLUE, label="Clés retrouvées par batch GCD")
    for position, row in zip(positions, detection):
        if row["vulnerable_keys"]:
            right.annotate(str(row["recovered_keys"]),
                           (position, row["vulnerable_keys"]), xytext=(0, 4),
                           textcoords="offset points", ha="center", color=INK, fontsize=12)
    right.set_xticks(list(positions), [r["shared_primes"] for r in detection])
    right.set_xlabel(f"Primes partagés plantés (lot de {DETECTION_SIZE} clés)")
    right.set_ylabel("Clés")
    right.set_title("Détection : toutes les clés touchées, aucun faux positif")
    right.legend()
    save_figure("gcd_scaling", figure)


if __name__ == "__main__":
    main()
