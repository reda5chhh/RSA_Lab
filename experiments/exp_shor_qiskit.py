"""Shor's order finding on simulated qubits (Qiskit Aer), checked against shor.py.

Figure shor_qiskit_circuit: the 12-qubit circuit for a = 7, n = 15.
Figure shor_qiskit: measured outcomes of that circuit, side by side with the
direct state-vector simulation of shor.py; both must show the same four peaks.
CSV shor_qiskit: one factorisation per small semiprime, with the qubit count.
"""

import random
from collections import Counter
from time import perf_counter

import matplotlib.pyplot as plt
import numpy as np

from experiments.common import BLUE, ORANGE, save_csv, save_figure
from rsalab.attacks.shor import measure_period_register
from rsalab.attacks.shor_qiskit import factor_with_circuit, order_finding_circuit, sample_measurements

# Textbook example: 7 has order 4 modulo 15, Q = 2^8 = 256.
HISTOGRAM_A, HISTOGRAM_N = 7, 15
SHOTS = 1000
# (n, a) with a coprime to n and a good base (even order, a^(r/2) != -1).
CASES = ((15, 7), (21, 2), (33, 5), (35, 2))
SEED = 2026


def main() -> None:
    circuit = order_finding_circuit(HISTOGRAM_A, HISTOGRAM_N)
    figure = circuit.draw("mpl", fold=-1, style={"name": "bw"})
    save_figure("shor_qiskit_circuit", figure)

    qiskit_counts = sample_measurements(HISTOGRAM_A, HISTOGRAM_N, SHOTS, SEED)
    rng = random.Random(SEED)
    direct_counts = Counter(
        measure_period_register(HISTOGRAM_A, HISTOGRAM_N, rng)[0] for _ in range(SHOTS)
    )
    print("Qiskit:", dict(sorted(qiskit_counts.items())))
    print("Direct:", dict(sorted(direct_counts.items())))

    rows = []
    for n, a in CASES:
        start = perf_counter()
        factors = factor_with_circuit(n, a, shots=100, seed=SEED)
        elapsed = perf_counter() - start
        assert factors is not None, f"no factor for n = {n}, a = {a}"
        rows.append(
            {
                "n": n,
                "a": a,
                "qubits": 3 * n.bit_length(),
                "p": factors[0],
                "q": factors[1],
                "seconds_text": f"{elapsed:.2f}",
            }
        )
        print(rows[-1])
    save_csv("shor_qiskit", rows)

    figure, axis = plt.subplots(figsize=(9, 4.6))
    outcomes = np.array(sorted(set(qiskit_counts) | set(direct_counts)))
    width = 10
    axis.bar(outcomes - width / 2, [qiskit_counts.get(y, 0) for y in outcomes], width, color=BLUE, label="Qiskit Aer : 12 qubits et portes")
    axis.bar(outcomes + width / 2, [direct_counts[y] for y in outcomes], width, color=ORANGE, label="Vecteur d'état direct (shor.py)")
    axis.set_xlim(-16, 256)
    axis.set_xticks(range(0, 257, 64))
    axis.set_xlabel("Mesure y du registre de comptage (Q = 256)")
    axis.set_ylabel(f"Occurrences sur {SHOTS}")
    axis.set_title("a = 7, n = 15 : mêmes pics aux multiples de Q/r = 64")
    axis.set_ylim(0, 1.5 * max(max(qiskit_counts.values()), max(direct_counts.values())))
    axis.legend(loc="upper center", ncol=2, fontsize=11)
    figure.tight_layout()
    save_figure("shor_qiskit", figure)


if __name__ == "__main__":
    main()
