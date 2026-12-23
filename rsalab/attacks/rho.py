"""Pollard rho: factor n in about sqrt(p) steps, p the smallest prime factor.

Iterate x <- x^2 + c mod n. Modulo the unknown p the sequence takes values in a
set of size p, so by the birthday paradox two of them collide after about
sqrt(p) steps. A collision modulo p that is not one modulo n means p divides
x_i - x_j, so gcd(|x_i - x_j|, n) is a proper factor. Floyd's tortoise and hare
detects the cycle in constant memory.

Known limitation: on a prime power n = p^k the collision modulo p happens at the
same step as the one modulo n, so the gcd jumps straight from 1 to n and the run
reports a closed cycle. Fermat and trial division cover that case instead.

Cost O(n^(1/4)) for a balanced modulus: far better than trial division, still
exponential in the bit length, so it only reaches small factors (~2^40 here).
Brent's trick batches the gcds: multiply BATCH differences together and take a
single gcd, which replaces most gcds by one multiplication.
"""

import math

from rsalab.attacks import AttackResult, Budget

BATCH = 128  # differences multiplied together before one gcd (Brent, 1980)


def _step(x: int, c: int, n: int) -> int:
    """One move of the pseudo-random walk x -> x^2 + c mod n."""
    return (x * x + c) % n


def _replay(n: int, c: int, checkpoint: tuple[int, int], steps: int) -> tuple[int, int]:
    """Redo a batch one step at a time, checking every gcd.

    Returns (factor, step) with factor = 0 when the batch really held nothing.
    Needed when the batched product has absorbed p and q at once, and when a
    cycle closes mid-batch.
    """
    tortoise, hare = checkpoint
    for step in range(1, steps + 1):
        tortoise = _step(tortoise, c, n)
        hare = _step(_step(hare, c, n), c, n)
        common = math.gcd(abs(tortoise - hare), n)
        if 1 < common < n:
            return common, step
    return 0, steps


def pollard_rho(
    n: int,
    max_iterations: int | None = None,
    timeout: float | None = None,
    c: int = 1,
    x0: int = 2,
) -> AttackResult:
    """Factor n by cycle detection. One iteration = one step of the hare pair.

    c and x0 define the pseudo-random walk; on failure a different c is worth
    trying, as the cycle length depends on it.
    """
    budget = Budget(max_iterations, timeout)
    if n % 2 == 0:
        return budget.found(n, 2, 0) if n > 2 else budget.failed(0, "n is prime")
    tortoise = hare = x0
    checkpoint, checkpoint_iteration, product, iterations = (x0, x0), 0, 1, 0
    while not (reason := budget.exceeded(iterations, BATCH)):
        iterations += 1
        tortoise = _step(tortoise, c, n)
        hare = _step(_step(hare, c, n), c, n)
        difference = abs(tortoise - hare)
        if difference:
            product = product * difference % n
        if difference and iterations % BATCH:
            continue
        # End of a batch, or a closed cycle: time to look at the product.
        common = math.gcd(product, n)
        if 1 < common < n:
            return budget.found(n, common, iterations)
        if common == n:
            # The batch swallowed both factors: replay it step by step.
            factor, step = _replay(n, c, checkpoint, iterations - checkpoint_iteration)
            if factor:
                return budget.found(n, factor, checkpoint_iteration + step)
            return budget.failed(
                iterations, f"only trivial factors with c={c}, retry with another c"
            )
        if difference == 0:
            # gcd(product, n) = 1: no step of this batch held a factor either.
            return budget.failed(iterations, f"cycle closed with c={c}, retry with another c")
        checkpoint, checkpoint_iteration, product = (tortoise, hare), iterations, 1
    return budget.failed(iterations, reason)
