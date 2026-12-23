"""Fermat iterations and time against |p-q|, compared with (p-q)^2 / (8 sqrt(n))."""

from statistics import median

import matplotlib.pyplot as plt

from experiments.common import BLUE, MUTED, save_csv, save_figure
from rsalab.attacks.fermat import expected_iterations, fermat
from rsalab.core import keygen

BITS = 128
# With sqrt(n) close to 2^64, theory predicts one step near gap = 2^33.5 and about
# 2^23 steps (a few seconds) at 2^45.
GAP_EXPONENTS = range(28, 46)
RUNS = 5


def main() -> None:
    rows = []
    for exponent in GAP_EXPONENTS:
        results, gaps, predictions = [], [], []
        for run in range(RUNS):
            seed = 1000 * exponent + run
            key = keygen(BITS, seed=seed, close_primes_gap=2**exponent)
            result = fermat(key.n)
            assert result.factors == tuple(sorted((key.p, key.q)))
            gap = abs(key.p - key.q)
            results.append(result)
            gaps.append(gap)
            predictions.append(expected_iterations(key.n, gap))
        rows.append(
            {
                "bits": BITS,
                "gap_log2": exponent,
                "median_gap": median(gaps),
                "median_iterations": median(r.iterations for r in results),
                "theory_iterations": median(predictions),
                "median_seconds": median(r.elapsed for r in results),
            }
        )
        print(rows[-1])
    save_csv("fermat_vs_gap", rows)

    gaps = [r["median_gap"] for r in rows]
    figure, (top, bottom) = plt.subplots(2, 1, sharex=True, figsize=(9, 7.5))
    # At least one value of a is always tested, hence the floor at 1.
    theory = [max(1, r["theory_iterations"]) for r in rows]
    top.plot(gaps, theory, "--", color=MUTED, label=r"Théorie : $(p-q)^2 / (8\sqrt{n})$, min. 1")
    top.plot(gaps, [r["median_iterations"] for r in rows], "o", color=BLUE, label="Mesure")
    top.set_ylabel("Itérations")
    top.set_title(f"Fermat : le coût croît comme le carré de |p − q| (n de {BITS} bits)")
    top.legend()
    bottom.plot(gaps, [r["median_seconds"] for r in rows], "o-", color=BLUE)
    bottom.set_ylabel("Temps médian (s)")
    bottom.set_xlabel("Écart |p − q|")
    bottom.set_xscale("log", base=2)
    for axes in (top, bottom):
        axes.set_yscale("log")
    figure.align_ylabels()
    save_figure("fermat_vs_gap", figure)


if __name__ == "__main__":
    main()
