"""Shor's order finding as a real qubit circuit, simulated gate by gate with Qiskit.

shor.py computes the final state of the quantum step directly. Here the same step
is built as a circuit of qubits and gates, as it would run on a quantum computer,
and executed by Qiskit's Aer simulator (IBM). For n = 15, a = 7 it uses 12 qubits.

Registers. With L = bit length of n:
  - counting register, t = 2L qubits (Q = 2^t >= n^2, as in shor.py), each put
    in (|0> + |1>)/sqrt(2) by a Hadamard gate: together, all x < Q at once;
  - work register, L qubits, initialised to |1> by an X gate.

Modular exponentiation. Write x = sum_k x_k 2^k. Then a^x = prod_k (a^(2^k))^(x_k),
so counting qubit k controls one multiplication of the work register by
a^(2^k) mod n (repeated squaring: t controlled multiplications, not Q). The
work register then holds a^x mod n entangled with every x.

Multiplication by c mod n (gcd(c, n) = 1) maps each w < n to c*w mod n: a
permutation of basis states, hence a unitary; states w >= n are left alone.
It is given to the circuit as that permutation matrix (an "oracle" block)
with one control qubit. Real
hardware would need it decomposed into elementary gates, which costs about
2L + 3 qubits (Beauregard, 2003); the block keeps this demo general (any small
n, any a) instead of the usual circuit hard-coded for n = 15.

Inverse QFT, written from H and controlled-phase gates. Measuring the counting
register gives y with y/Q close to s/r; the continued-fraction post-processing
of shor.py then recovers r.

Cost. Aer stores 2^(3L) amplitudes: 4096 for n = 15, 2^15 for n = 21. Like
shor.py, the simulation is exponential; only real qubits would make it fast.
"""

import math

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister, transpile
from qiskit.circuit import ControlledGate
from qiskit.circuit.library import UnitaryGate
from qiskit_aer import AerSimulator

from rsalab.attacks.shor import order_from_measurement


def controlled_modular_multiplication(c: int, n: int, width: int) -> ControlledGate:
    """Controlled |w> -> |c*w mod n> on `width` work qubits plus 1 control qubit.

    Qiskit orders qubits little-endian and lists the control first, so the
    control is bit 0 of the basis index and the work value is index >> 1. The
    gate is defined by this full permutation matrix, which Aer applies at once;
    Qiskit's own .control() would synthesise it into elementary gates instead,
    about 10 times slower per extra bit of n. It is drawn as a control dot on
    the counting qubit and a box on the work register.
    """
    size = 1 << width
    multiply = np.zeros((size, size))
    for w in range(size):
        multiply[c * w % n if w < n else w, w] = 1
    controlled = np.zeros((2 * size, 2 * size))
    for index in range(2 * size):
        control, w = index & 1, index >> 1
        target = (c * w % n if w < n else w) if control else w
        controlled[(target << 1) | control, index] = 1
    definition = QuantumCircuit(width + 1)
    definition.unitary(controlled, range(width + 1))
    return ControlledGate(
        "c-mult",
        width + 1,
        [],
        definition=definition,
        num_ctrl_qubits=1,
        base_gate=UnitaryGate(multiply, label=f"×{c} mod {n}"),
    )


def inverse_qft(t: int) -> QuantumCircuit:
    """The inverse quantum Fourier transform on t qubits (little-endian).

    The QFT is H on each qubit followed by controlled phases 2*pi/2^(j-m+1), then
    a reversal of the qubit order; its inverse runs the same gates backwards with
    the opposite angles.
    """
    circuit = QuantumCircuit(t, name="QFT†")
    for j in range(t // 2):
        circuit.swap(j, t - 1 - j)
    for j in range(t):
        for m in range(j):
            circuit.cp(-math.pi / (1 << (j - m)), m, j)
        circuit.h(j)
    return circuit


def order_finding_circuit(a: int, n: int) -> QuantumCircuit:
    """The quantum part of Shor for base a modulo n (module docstring)."""
    width = n.bit_length()
    t = 2 * width
    counting = QuantumRegister(t, "x")
    work = QuantumRegister(width, "w")
    result = ClassicalRegister(t, "y")
    circuit = QuantumCircuit(counting, work, result)
    circuit.h(counting)
    circuit.x(work[0])
    for k in range(t):
        multiplier = controlled_modular_multiplication(pow(a, 1 << k, n), n, width)
        circuit.append(multiplier, [counting[k], *work])
    circuit.append(inverse_qft(t).to_gate(), counting)  # drawn as one box
    circuit.measure(counting, result)
    return circuit


def sample_measurements(a: int, n: int, shots: int, seed: int) -> dict[int, int]:
    """Run the circuit `shots` times on the Aer simulator; return {y: count}."""
    simulator = AerSimulator(seed_simulator=seed)
    circuit = transpile(order_finding_circuit(a, n), simulator)
    counts = simulator.run(circuit, shots=shots).result().get_counts()
    return {int(bits, 2): count for bits, count in counts.items()}


def factor_with_circuit(n: int, a: int, shots: int, seed: int) -> tuple[int, int] | None:
    """Factor n with base a: measure, recover r by continued fractions, split.

    Returns (p, q) with 1 < p <= q, or None when a is a bad base (odd order, or
    a^(r/2) = -1 mod n) or no measurement revealed r. gcd(a, n) must be 1.
    """
    q = 1 << (2 * n.bit_length())
    for y in sample_measurements(a, n, shots, seed):
        r = order_from_measurement(y, q, a, n)
        if r is None or r % 2:
            continue
        half = pow(a, r // 2, n)
        if half == n - 1:
            return None
        p = math.gcd(half - 1, n)
        if 1 < p < n:
            return min(p, n // p), max(p, n // p)
    return None
