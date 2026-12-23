"""Factorisation and weak-key attacks, one module each.

Every single-key attack returns an AttackResult and accepts max_iterations and
timeout, so that a hopeless attack stops cleanly instead of running forever.
"""

import time
from dataclasses import dataclass

# Reading the clock costs about as much as one attack step, so attacks with very
# cheap steps read it only once every CLOCK_PERIOD iterations.
CLOCK_PERIOD = 1024


@dataclass(frozen=True)
class AttackResult:
    """Outcome of one attack.

    factors: (p, q) with p <= q when the modulus was split, else None.
    iterations: number of elementary steps, as defined by each attack.
    reason: why the attack stopped.
    message: plaintext, for the one attack (small e) that bypasses factoring.
    """

    success: bool
    factors: tuple[int, int] | None
    iterations: int
    elapsed: float
    reason: str
    message: int | None = None


class Budget:
    """Iteration and time limits of one attack run. None means unlimited."""

    def __init__(self, max_iterations: int | None = None, timeout: float | None = None):
        self.max_iterations = max_iterations
        self.timeout = timeout
        self.start = time.perf_counter()

    def elapsed(self) -> float:
        return time.perf_counter() - self.start

    def exceeded(self, iterations: int, clock_period: int = 1) -> str | None:
        """Reason to stop after `iterations` steps, or None to go on."""
        if self.max_iterations is not None and iterations >= self.max_iterations:
            return "iteration limit reached"
        if (
            self.timeout is not None
            and iterations % clock_period == 0
            and self.elapsed() >= self.timeout
        ):
            return "timeout"
        return None

    def found(self, n: int, factor: int, iterations: int) -> AttackResult:
        """Successful result, from any proper factor of n."""
        p, q = sorted((factor, n // factor))
        return AttackResult(True, (p, q), iterations, self.elapsed(), "factor found")

    def failed(self, iterations: int, reason: str) -> AttackResult:
        return AttackResult(False, None, iterations, self.elapsed(), reason)


def small_e_root(
    n: int, e: int, c: int, max_iterations: int | None = None, timeout: float | None = None
) -> AttackResult:
    """Unpadded message with a small e: if m^e < n, the integer e-th root is m.

    Textbook RSA does not reduce anything when m^e stays below n, so taking the
    exact e-th root of the ciphertext recovers the plaintext without touching
    the factorisation. This is why real RSA always pads (OAEP).

    One iteration = one root extraction. The key is not factored, so factors
    stays None and the plaintext is returned in `message`.
    """
    from rsalab.core import iroot  # imported here to avoid a circular import

    budget = Budget(max_iterations, timeout)
    root = iroot(c, e)
    if root**e == c:
        return AttackResult(True, None, 1, budget.elapsed(), "e-th root is exact", root)
    return budget.failed(1, "c is not a perfect e-th power: the message wrapped around n")
