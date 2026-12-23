"""Pollard p-1: breaks a key whose p - 1 has only small prime factors.

Fermat's little theorem gives a^(p-1) = 1 (mod p). If every prime power dividing
p - 1 is at most B1, then p - 1 divides
    M = prod_{prime r <= B1} r^floor(log_r B1),
so a^M = 1 (mod p) and p divides a^M - 1: gcd(a^M - 1, n) exposes p. The whole
attack costs O(B1 log B1 log n) and needs no knowledge of p.

Stage 2 (B1 < r <= B2) catches a p - 1 that is B1-smooth except for a single
larger prime r: starting from a^M, the powers (a^M)^r are run through for all
primes r up to B2, which is far cheaper than raising B1 to B2.

This is exactly why RSA standards once demanded "strong primes", with p - 1
having a large prime factor. Primes of 1024 bits drawn at random already satisfy
that with overwhelming probability, which is why the requirement has faded.
"""

import math

from rsalab.attacks import AttackResult, Budget
from rsalab.core import primes_up_to

DEFAULT_B1 = 100_000
DEFAULT_B2 = 2_000_000
BASE = 2  # any base coprime to n works; 2 makes the first squarings cheap


def pollard_pm1(
    n: int,
    b1: int = DEFAULT_B1,
    b2: int | None = DEFAULT_B2,
    max_iterations: int | None = None,
    timeout: float | None = None,
) -> AttackResult:
    """Factor n when p - 1 is b1-smooth (or b1-smooth but one prime <= b2).

    One iteration = one prime processed, in either stage.
    """
    budget = Budget(max_iterations, timeout)
    if math.gcd(BASE, n) > 1:
        return budget.found(n, math.gcd(BASE, n), 0)
    small_primes = primes_up_to(b1)
    power, iterations = BASE, 0
    for prime in small_primes:
        if reason := budget.exceeded(iterations, 1):
            return budget.failed(iterations, reason)
        iterations += 1
        # Raise to r^k with r^k <= b1: that covers every prime power dividing p-1.
        for _ in range(int(math.log(b1, prime))):
            power = pow(power, prime, n)
        common = math.gcd(power - 1, n)
        if common == n:
            return budget.failed(iterations, "a^M = 1 mod n: both factors absorbed, lower B1")
        if common > 1:
            return budget.found(n, common, iterations)
    if not b2 or b2 <= b1:
        return budget.failed(iterations, f"p-1 is not {b1}-smooth")
    # Stage 2: one extra prime factor r in (b1, b2].
    for prime in primes_up_to(b2)[len(small_primes) :]:
        if reason := budget.exceeded(iterations, 1):
            return budget.failed(iterations, reason)
        iterations += 1
        common = math.gcd(pow(power, prime, n) - 1, n)
        if 1 < common < n:
            return budget.found(n, common, iterations)
    return budget.failed(iterations, f"p-1 is not {b1}-smooth even with one prime up to {b2}")
