"""Attack x scenario matrix: which weakness each attack can exploit, and how fast.

Every cell runs one attack against one key under the same budget, so the matrix
says exactly what the recommendations rest on. Keys are 256 bits throughout:
large enough that no attack succeeds by accident, small enough for the sweep to
run in a couple of minutes.
"""

import random

import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

from experiments.common import BLUE, GRID, INK, MUTED, save_csv, save_figure
from rsalab.attacks import small_e_root
from rsalab.attacks.fermat import fermat
from rsalab.attacks.gcd import batch_gcd
from rsalab.attacks.pollard_pm1 import pollard_pm1
from rsalab.attacks.rho import pollard_rho
from rsalab.attacks.trial import trial_division
from rsalab.attacks.wiener import wiener
from rsalab.core import (
    encrypt,
    keygen,
    keygen_small_d,
    keygen_smooth,
    safe_prime,
    text_to_int,
)

BITS = 256
BUDGET = 5.0  # seconds per cell
TRIAL_ITERATIONS = 2_000_000  # divisors up to about 6 million
SMOOTH_BOUND = 10_000
TINY_FACTOR_BITS = 22  # 4.2 million: within the 6 million divisors tested below
SMALL_FACTOR_BITS = 40  # a safe prime: only rho can get there
FERMAT_GAP = 2**32
MESSAGE = text_to_int("court")  # short enough that m^3 < n in the small-e scenario


def scenarios() -> dict[str, tuple]:
    """One key per scenario, plus the sibling modulus of the shared-prime case."""
    sibling = keygen(BITS, seed=201)
    keys = {
        "clé saine": keygen(BITS, seed=200),
        "primes proches": keygen(BITS, seed=202, close_primes_gap=FERMAT_GAP),
        "prime partagé": keygen(BITS, seed=203, shared_prime=sibling.p),
        "petit d": keygen_small_d(BITS, seed=204),
        "p-1 friable": keygen_smooth(BITS, SMOOTH_BOUND, seed=205),
        f"facteur {TINY_FACTOR_BITS} bits": keygen(
            BITS, seed=206, shared_prime=keygen(2 * TINY_FACTOR_BITS, seed=207).p
        ),
        f"facteur {SMALL_FACTOR_BITS} bits": keygen(
            BITS, seed=208, shared_prime=safe_prime(SMALL_FACTOR_BITS, random.Random(209))
        ),
        "petit e sans padding": keygen(BITS, e=3, seed=210),
    }
    return {name: (key, sibling.n) for name, key in keys.items()}


def attacks() -> dict[str, object]:
    """Attack name -> function of (n, e, c, others) returning an AttackResult."""
    return {
        "Division successive": lambda n, e, c, o: trial_division(n, TRIAL_ITERATIONS, BUDGET),
        "Fermat": lambda n, e, c, o: fermat(n, timeout=BUDGET),
        "GCD par lots": lambda n, e, c, o: _batch(n, o),
        "Pollard p-1": lambda n, e, c, o: pollard_pm1(n, timeout=BUDGET),
        "Pollard rho": lambda n, e, c, o: pollard_rho(n, timeout=BUDGET),
        "Wiener": lambda n, e, c, o: wiener(n, e, timeout=BUDGET),
        "Racine e-ième": lambda n, e, c, o: small_e_root(n, e, c, timeout=BUDGET),
    }


def _batch(n: int, others: tuple[int, ...]):
    """Batch GCD of n against the sibling moduli, as an AttackResult."""
    from rsalab.attacks import Budget

    budget = Budget(timeout=BUDGET)
    found = [f for f in batch_gcd([n, *others]) if f.index == 0]
    if found:
        return budget.found(n, found[0].p, 1 + len(others))
    return budget.failed(1 + len(others), "no prime shared with the other moduli")


def main() -> None:
    cases, pipeline = scenarios(), attacks()
    rows = []
    for attack_name, run in pipeline.items():
        for scenario_name, (key, sibling) in cases.items():
            result = run(key.n, key.e, encrypt(MESSAGE, key.public), (sibling,))
            if result.success and result.factors:
                assert result.factors == tuple(sorted((key.p, key.q)))
            rows.append(
                {
                    "attack": attack_name,
                    "scenario": scenario_name,
                    "success": int(result.success),
                    "seconds": round(result.elapsed, 4),
                    "iterations": result.iterations,
                    "reason": result.reason,
                }
            )
            print(f"{attack_name:20} {scenario_name:22} "
                  f"{'OK' if result.success else '--'} {result.elapsed:7.3f}s")
    save_csv("scenario_matrix", rows)

    attack_names, scenario_names = list(pipeline), list(cases)
    figure, axes = plt.subplots(figsize=(13.5, 6.4))
    for row, attack_name in enumerate(attack_names):
        for column, scenario_name in enumerate(scenario_names):
            cell = next(
                r for r in rows if r["attack"] == attack_name and r["scenario"] == scenario_name
            )
            success = bool(cell["success"])
            # Success is a state, not a magnitude: one accent colour, one neutral.
            axes.add_patch(
                Rectangle((column - 0.46, row - 0.46), 0.92, 0.92,
                          facecolor=BLUE if success else GRID, edgecolor="white", linewidth=2)
            )
            seconds = cell["seconds"]
            if not success:
                label = "—"
            elif seconds < 0.001:
                label = "< 1 ms"  # below the clock's useful resolution
            elif seconds < 1:
                label = f"{seconds * 1000:.0f} ms"
            else:
                label = f"{seconds:.1f} s"
            axes.text(column, row, label, ha="center", va="center",
                      color="white" if success else MUTED, fontsize=12,
                      fontweight="bold" if success else "normal")
    axes.set_xlim(-0.5, len(scenario_names) - 0.5)
    axes.set_ylim(len(attack_names) - 0.5, -0.5)
    axes.set_xticks(range(len(scenario_names)), scenario_names, rotation=30, ha="right")
    axes.set_yticks(range(len(attack_names)), attack_names)
    axes.tick_params(length=0, labelcolor=INK)
    axes.grid(False)
    for spine in axes.spines.values():
        spine.set_visible(False)
    axes.set_title(
        f"Chaque attaque ne casse que sa faiblesse (clés de {BITS} bits, budget {BUDGET:.0f} s)",
        pad=46,
    )
    legend_keys = [
        Rectangle((0, 0), 1, 1, facecolor=BLUE, label="Réussite (temps mesuré)"),
        Rectangle((0, 0), 1, 1, facecolor=GRID, label="Échec dans le budget"),
    ]
    axes.legend(handles=legend_keys, loc="lower left", bbox_to_anchor=(0, 1.01),
                ncols=2, labelcolor=MUTED)
    save_figure("scenario_matrix", figure)


if __name__ == "__main__":
    main()
