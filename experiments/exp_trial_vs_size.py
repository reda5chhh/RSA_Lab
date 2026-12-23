"""Trial division time against modulus size: exponential growth in the bit count."""

from statistics import median

import matplotlib.pyplot as plt

from experiments.common import BLUE, INK, MUTED, save_csv, save_figure
from rsalab.attacks.trial import trial_division
from rsalab.core import keygen

SIZES = range(24, 57, 4)  # bits
RUNS = 5  # a different seeded key for each run, then the median


def main() -> None:
    rows = []
    for bits in SIZES:
        results = []
        for run in range(RUNS):
            key = keygen(bits, seed=1000 * bits + run)
            result = trial_division(key.n)
            assert result.factors == tuple(sorted((key.p, key.q)))
            results.append(result)
        rows.append(
            {
                "bits": bits,
                "median_iterations": median(r.iterations for r in results),
                "median_seconds": median(r.elapsed for r in results),
                # Pre-rounded for the LaTeX table, which prints the column as is.
                "median_seconds_text": f"{median(r.elapsed for r in results):.4g}",
                "min_seconds": min(r.elapsed for r in results),
                "max_seconds": max(r.elapsed for r in results),
            }
        )
        print(rows[-1])
    save_csv("trial_vs_size", rows)

    bits = [r["bits"] for r in rows]
    seconds = [r["median_seconds"] for r in rows]
    # Theory: time proportional to sqrt(n) = 2^(bits/2), anchored on the last point.
    theory = [seconds[-1] * 2 ** ((b - bits[-1]) / 2) for b in bits]
    figure, axes = plt.subplots()
    axes.plot(bits, theory, "--", color=MUTED, label=r"Théorie : $\propto 2^{b/2}$")
    axes.plot(bits, seconds, "o-", color=BLUE, label=f"Mesure (médiane de {RUNS} clés)")
    axes.annotate(
        f"{seconds[-1]:.1f} s", (bits[-1], seconds[-1]), xytext=(-12, 2),
        textcoords="offset points", ha="right", color=INK,
    )
    axes.set_yscale("log")
    axes.set_xticks(bits)
    axes.set_xlabel("Taille du module n (bits)")
    axes.set_ylabel("Temps (s)")
    axes.set_title("Division successive : le temps double tous les 2 bits")
    axes.legend()
    save_figure("trial_vs_size", figure)


if __name__ == "__main__":
    main()
