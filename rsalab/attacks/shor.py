"""Shor's algorithm (1994), with its quantum step simulated on a classical machine.

Why it breaks RSA. Pick a random a coprime to n and let r be its order, the
smallest r > 0 with a^r = 1 (mod n). If r is even and a^(r/2) != -1 (mod n), then
    (a^(r/2) - 1)(a^(r/2) + 1) = a^r - 1 = 0 (mod n)
while neither factor is 0 mod n, so gcd(a^(r/2) - 1, n) is a proper factor of n.
For n = pq this happens for at least half of the a's. Factoring therefore reduces
to order finding, and that is the only step a quantum computer accelerates.

The quantum step (order finding). With t = 2L qubits, L = bit length of n, and
Q = 2^t >= n^2:
  1. Put the first register in the uniform superposition of all x < Q.
  2. Compute f(x) = a^x mod n into a second register, for every x at once.
  3. Measure the second register: some value v. The first register collapses to
     the x with a^x = v, i.e. x0, x0 + r, x0 + 2r, ...: a periodic state.
  4. Apply the quantum Fourier transform (QFT) and measure: the outcome y is,
     with high probability, within 1/2 of a multiple s*Q/r.
Then y/Q is close to s/r with Q >= n^2, so s/r is a convergent of the continued
fraction of y/Q (same tool as Wiener's attack): its denominator gives r, or a
divisor of r when gcd(s, r) > 1, in which case the run is simply repeated.

Cost. On a quantum computer, O(L^3) gates: polynomial, which is why 2048-bit RSA
would fall. This simulation stores all Q = n^2 amplitudes, so it is exponential
in L and only reaches toy moduli: it reproduces the exact measurement statistics
of the quantum circuit, not its speed. The QFT on the state vector is a discrete
Fourier transform, computed here with numpy's FFT.
"""

import math
import random

import numpy as np

from rsalab.attacks import AttackResult, Budget
from rsalab.attacks.wiener import continued_fraction, convergents
from rsalab.core import iroot, is_prime

# The state vector holds Q = 2^(2L) complex amplitudes of 16 bytes each. At
# L = 10 that is 2^20 amplitudes, 16 MiB; every extra bit multiplies it by 4.
MAX_SIMULATED_BITS = 10


def measure_period_register(a: int, n: int, rng: random.Random) -> tuple[int, int]:
    """Simulate one run of the quantum order-finding circuit; return (y, Q).

    Steps 2-4 of the module docstring, on the explicit state vector. Measuring
    the second register first and picking a uniform x0 gives v = f(x0) with the
    right probability (proportional to how many x map to v).
    """
    q = 1 << (2 * n.bit_length())
    values = np.empty(q, dtype=np.int64)
    power = 1
    for x in range(q):  # f(x) = a^x mod n, the modular-exponentiation oracle
        values[x] = power
        power = power * a % n
    observed = values[rng.randrange(q)]
    state = (values == observed).astype(complex)
    state /= np.linalg.norm(state)
    amplitudes = np.fft.fft(state) / math.sqrt(q)  # QFT (unitary normalisation)
    probabilities = np.abs(amplitudes) ** 2
    probabilities /= probabilities.sum()  # absorb floating-point rounding
    generator = np.random.default_rng(rng.getrandbits(64))
    return int(generator.choice(q, p=probabilities)), q


def order_from_measurement(y: int, q: int, a: int, n: int) -> int | None:
    """Classical post-processing: the smallest convergent denominator d < n of
    y/q with a^d = 1 (mod n), or None when this measurement does not reveal r."""
    for _, d in convergents(continued_fraction(y, q)):
        if d >= n:
            break
        if d > 0 and pow(a, d, n) == 1:
            return d
    return None


def _perfect_power_base(n: int) -> int | None:
    """b with n = b^k for some k >= 2, else None. Shor needs n not a prime power."""
    for k in range(2, n.bit_length() + 1):
        base = iroot(n, k)
        if base**k == n:
            return base
    return None


def shor(
    n: int,
    max_iterations: int | None = None,
    timeout: float | None = None,
    seed: int | None = None,
) -> AttackResult:
    """Factor n with Shor's algorithm. One iteration = one random a tried, i.e.
    at most one run of the (simulated) quantum circuit."""
    budget = Budget(max_iterations, timeout)
    if n % 2 == 0:
        return budget.found(n, 2, 0) if n > 2 else budget.failed(0, "n is prime")
    if is_prime(n):
        return budget.failed(0, "n is prime")
    if base := _perfect_power_base(n):
        return budget.found(n, base, 0)
    if n.bit_length() > MAX_SIMULATED_BITS:
        return budget.failed(
            0,
            f"{n.bit_length()}-bit n: simulating 2^{2 * n.bit_length()} amplitudes "
            f"is out of reach (limit {MAX_SIMULATED_BITS} bits); a quantum computer is needed",
        )
    rng = random.Random(seed)
    iterations = 0
    while not (reason := budget.exceeded(iterations)):
        iterations += 1
        a = rng.randrange(2, n - 1)
        if (common := math.gcd(a, n)) > 1:
            return budget.found(n, common, iterations)  # lucky draw, no quantum step
        y, q = measure_period_register(a, n, rng)
        r = order_from_measurement(y, q, a, n)
        if r is None or r % 2:
            continue  # measurement gave a divisor of r, or r is odd: new a
        half = pow(a, r // 2, n)
        if half == n - 1:
            continue  # a^(r/2) = -1: the two gcds are trivial
        return budget.found(n, math.gcd(half - 1, n), iterations)
    return budget.failed(iterations, reason)
