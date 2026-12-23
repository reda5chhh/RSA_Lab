"""Shared primes across a batch of moduli.

If two keys were generated with a faulty RNG, they may share a prime:
    n1 = p*q1, n2 = p*q2  =>  gcd(n1, n2) = p,
and a single Euclid run, costing O(log^2 n) bit operations, breaks both keys.
This is not hypothetical: large internet-wide scans (Lenstra et al. and
Heninger et al., 2012) found hundreds of thousands of such keys.

Two ways to search a batch of N moduli:
- pairwise: every pair, N(N-1)/2 gcds, O(N^2);
- batch GCD (Bernstein): one product tree and one remainder tree, which compute
  gcd(n_i, (prod_j n_j) / n_i) for every i in O(N log^2 N) quasi-linear time.
The second is what makes a batch of millions of keys feasible.
"""

import math
from dataclasses import dataclass

CO_FACTOR_LIMIT = 3  # a modulus of two primes can share at most p, q or n itself


@dataclass(frozen=True)
class SharedFactor:
    """One modulus found to share a prime, with the primes recovered."""

    index: int
    n: int
    p: int
    q: int
    partners: tuple[int, ...]  # indices of the moduli sharing the prime


def _pairs(moduli: list[int]) -> dict[int, set[int]]:
    """Index -> indices sharing a prime, found by testing every pair."""
    partners: dict[int, set[int]] = {}
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            if math.gcd(moduli[i], moduli[j]) > 1:
                partners.setdefault(i, set()).add(j)
                partners.setdefault(j, set()).add(i)
    return partners


def _factor_from_partners(
    moduli: list[int], partners: dict[int, set[int]]
) -> list[SharedFactor]:
    """Turn 'who shares with whom' into recovered primes, sorted by index."""
    found = []
    for i, others in sorted(partners.items()):
        n = moduli[i]
        # The gcd with one partner is a prime factor of n, unless the two moduli
        # are equal (duplicate key), in which case it is n itself.
        shared = next(
            (g for j in sorted(others) if 1 < (g := math.gcd(n, moduli[j])) < n), None
        )
        if shared is None:
            continue
        found.append(SharedFactor(i, n, *sorted((shared, n // shared)), tuple(sorted(others))))
    return found


def pairwise_gcd(moduli: list[int]) -> list[SharedFactor]:
    """All moduli sharing a prime, by brute force over the N(N-1)/2 pairs."""
    return _factor_from_partners(moduli, _pairs(moduli))


def product_tree(moduli: list[int]) -> list[list[int]]:
    """Levels of the binary tree whose leaves are the moduli and root their product.

    Level 0 holds the leaves; each next level multiplies neighbours pairwise, so
    the tree has ceil(log2 N) + 1 levels and the root has sum(log n_i) bits.
    """
    levels = [list(moduli)]
    while len(levels[-1]) > 1:
        bottom = levels[-1]
        levels.append(
            [math.prod(bottom[i : i + 2]) for i in range(0, len(bottom), 2)]
        )
    return levels


def remainder_tree(levels: list[list[int]]) -> list[int]:
    """Per leaf, the product of all moduli reduced modulo n_i^2.

    Walking down from the root, keep r = P mod (subtree product)^2. At the leaf
    this gives P mod n_i^2, and (P mod n_i^2) / n_i mod n_i equals
    prod_{j != i} n_j mod n_i, whose gcd with n_i is the shared prime. Squaring
    is what keeps the division by n_i exact (Bernstein's trick).
    """
    remainders = [levels[-1][0]]
    for level in reversed(levels[:-1]):
        remainders = [
            remainders[index // 2] % (value * value) for index, value in enumerate(level)
        ]
    return remainders


def batch_gcd(moduli: list[int]) -> list[SharedFactor]:
    """Same result as pairwise_gcd, in O(N log^2 N) via product and remainder trees.

    The trees say *which* moduli share a prime with the rest of the batch; the
    pairing step then runs only on those few suspects, so the N^2 term never
    shows up on a healthy batch.
    """
    if len(moduli) < 2:
        return []
    remainders = remainder_tree(product_tree(moduli))
    suspects = [i for i, n in enumerate(moduli) if math.gcd(remainders[i] // n, n) > 1]
    # A modulus sharing a prime divides the product of all the others, so every
    # key involved is a suspect: pairing the suspects finds every partnership.
    local = _pairs([moduli[i] for i in suspects])
    partners = {
        suspects[i]: {suspects[j] for j in others} for i, others in local.items()
    }
    return _factor_from_partners(moduli, partners)
