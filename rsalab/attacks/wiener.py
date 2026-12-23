"""Wiener's attack: a private exponent that is too small gives itself away.

From e*d = 1 (mod phi(n)) comes e*d - k*phi(n) = 1 for some k, hence
    |e/n - k/d| = |e*d - k*n| / (n*d)  which is small, because phi(n) ~ n.
Wiener (1990) showed that for d < n^(1/4) / 3 the fraction k/d is one of the
convergents of the continued fraction expansion of e/n. There are only O(log n)
convergents, so testing them all is instant.

Each candidate (k, d) gives phi = (e*d - 1) / k, and p, q are the roots of
    x^2 - (n - phi + 1)x + n = 0,
which is checked exactly in integer arithmetic. The symptom of the weakness is a
public exponent e of nearly the size of n.
"""

import math

from rsalab.attacks import AttackResult, Budget


def continued_fraction(numerator: int, denominator: int) -> list[int]:
    """Partial quotients a_0, a_1, ... of numerator/denominator (Euclid's quotients)."""
    quotients = []
    while denominator:
        quotients.append(numerator // denominator)
        numerator, denominator = denominator, numerator % denominator
    return quotients


def convergents(quotients: list[int]):
    """Successive best rational approximations h/k, from the recurrences
    h_i = a_i*h_{i-1} + h_{i-2} and k_i = a_i*k_{i-1} + k_{i-2}."""
    h_previous, h = 0, 1
    k_previous, k = 1, 0
    for quotient in quotients:
        h, h_previous = quotient * h + h_previous, h
        k, k_previous = quotient * k + k_previous, k
        yield h, k


def wiener(
    n: int, e: int, max_iterations: int | None = None, timeout: float | None = None
) -> AttackResult:
    """Recover p and q when d < n^(1/4)/3. One iteration = one convergent tested."""
    budget = Budget(max_iterations, timeout)
    iterations = 0
    for k, d in convergents(continued_fraction(e, n)):
        if reason := budget.exceeded(iterations, 1):
            return budget.failed(iterations, reason)
        iterations += 1
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        # p and q are roots of x^2 - sum*x + n, with sum = p + q = n - phi + 1.
        total = n - phi + 1
        discriminant = total * total - 4 * n
        if discriminant < 0:
            continue
        root = math.isqrt(discriminant)
        if root * root == discriminant and (total + root) % 2 == 0:
            return budget.found(n, (total + root) // 2, iterations)
    return budget.failed(iterations, "no convergent gives a factorisation: d is not small")
