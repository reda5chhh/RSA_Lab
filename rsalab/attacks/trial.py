"""Trial division: the most naive factorisation.

A composite n has a divisor d <= sqrt(n), so testing every d up to sqrt(n) is
enough. For a balanced RSA modulus p is close to sqrt(n): the cost is O(2^(b/2))
for b bits, which doubles every time n gains two bits.

Skipping candidates only gains a constant factor:
- "all":   2, 3, 4, 5, ...                  every integer
- "odd":   2, 3, 5, 7, 9, ...               1/2 of them
- "6k±1":  2, 3, 5, 7, 11, 13, 17, 19, ...  1/3 of them, since 6k, 6k±2 and 6k+3
           are divisible by 2 or 3
"""

import math
from collections.abc import Iterator
from itertools import chain, count

from rsalab.attacks import CLOCK_PERIOD, AttackResult, Budget

WHEELS = ("all", "odd", "6k±1")


def candidates(wheel: str) -> Iterator[int]:
    """Infinite increasing sequence of divisors to test."""
    if wheel == "all":
        return count(2)
    if wheel == "odd":
        return chain((2,), count(3, 2))
    if wheel == "6k±1":
        return chain((2, 3), (d for k in count(6, 6) for d in (k - 1, k + 1)))
    raise ValueError(f"unknown wheel {wheel!r}, expected one of {WHEELS}")


def trial_division(
    n: int,
    max_iterations: int | None = None,
    timeout: float | None = None,
    wheel: str = "6k±1",
) -> AttackResult:
    """Smallest factor of n by trial division. One iteration = one divisor tested."""
    budget = Budget(max_iterations, timeout)
    limit = math.isqrt(n)
    for iterations, d in enumerate(candidates(wheel)):
        if d > limit:
            return budget.failed(iterations, "no divisor up to sqrt(n): n is prime")
        if reason := budget.exceeded(iterations, CLOCK_PERIOD):
            return budget.failed(iterations, reason)
        if n % d == 0:
            return budget.found(n, d, iterations + 1)
    raise AssertionError("candidates() never ends")
