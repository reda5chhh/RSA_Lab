"""Fermat factorisation: fast when p and q are close to each other.

An odd n = p*q is a difference of two squares:
    n = a^2 - b^2 = (a - b)(a + b),  with a = (p+q)/2 and b = |p-q|/2.
Start from a = ceil(sqrt(n)), the smallest possible value, and increase a until
a^2 - n is a perfect square. The number of steps is
    (p+q)/2 - sqrt(n) = (sqrt(p) - sqrt(q))^2 / 2  ~  (p-q)^2 / (8 sqrt(n)),
the approximation holding when p and q are close. So the attack is immediate as
long as |p-q| is around n^(1/4), and hopeless for independent random primes,
where |p-q| is around sqrt(n).
"""

import math

from rsalab.attacks import CLOCK_PERIOD, AttackResult, Budget


def expected_iterations(n: int, gap: int) -> float:
    """Theoretical step count (p-q)^2 / (8 sqrt(n)) for |p-q| = gap."""
    return gap * gap / (8 * math.isqrt(n))


def fermat(
    n: int, max_iterations: int | None = None, timeout: float | None = None
) -> AttackResult:
    """Factor n as a difference of squares. One iteration = one value of a."""
    budget = Budget(max_iterations, timeout)
    if n % 2 == 0:  # n = 2 (mod 4) is never a difference of two squares
        return budget.found(n, 2, 0) if n > 2 else budget.failed(0, "n is prime")
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    b_squared = a * a - n
    iterations = 0
    while not (reason := budget.exceeded(iterations, CLOCK_PERIOD)):
        iterations += 1
        b = math.isqrt(b_squared)
        if b * b == b_squared:
            if a - b == 1:  # only the trivial n = 1 * n is left
                return budget.failed(iterations, "n is prime")
            return budget.found(n, a - b, iterations)
        b_squared += 2 * a + 1  # (a+1)^2 - n, without recomputing the square
        a += 1
    return budget.failed(iterations, reason)
