import math

import pytest

from rsalab.attacks.gcd import batch_gcd, pairwise_gcd, product_tree, remainder_tree
from rsalab.core import generate_batch, keygen
from rsalab.recover import recover

METHODS = (pairwise_gcd, batch_gcd)


def pairs_found(found):
    """Ground-truth-shaped view of a result: the sorted index pairs."""
    return sorted({tuple(sorted((f.index, j))) for f in found for j in f.partners})


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("shared", [0, 1, 3])
def test_detects_exactly_the_planted_pairs(method, shared):
    keys, truth = generate_batch(40, 128, shared_primes=shared, seed=50 + shared)
    found = method([k.n for k in keys])
    assert pairs_found(found) == truth
    assert len(found) == 2 * shared  # one entry per affected key, no false positive
    for item in found:
        assert item.p * item.q == item.n
        assert recover(item.n, keys[item.index].e, item.p).d == keys[item.index].d


@pytest.mark.parametrize("method", METHODS)
def test_no_false_positive_on_a_healthy_batch(method):
    keys, truth = generate_batch(60, 128, seed=51)
    assert truth == [] and method([k.n for k in keys]) == []


def test_both_methods_agree():
    keys, _ = generate_batch(50, 96, shared_primes=4, seed=52)
    moduli = [k.n for k in keys]
    assert batch_gcd(moduli) == pairwise_gcd(moduli)


@pytest.mark.parametrize("method", METHODS)
def test_edge_cases(method):
    assert method([]) == method([15]) == []
    key = keygen(64, seed=53)
    # Three keys on one prime, and a duplicated modulus.
    others = [keygen(64, seed=54 + i, shared_prime=key.p) for i in range(2)]
    moduli = [key.n, *[k.n for k in others], key.n]
    found = method(moduli)
    assert {f.index for f in found} == {0, 1, 2, 3}
    assert all(f.p * f.q == f.n and 1 < f.p < f.n for f in found)


def test_trees():
    moduli = [15, 7, 11, 13, 17]  # odd length: the tree is not perfectly balanced
    levels = product_tree(moduli)
    assert levels[0] == moduli and levels[-1] == [math.prod(moduli)]
    assert len(levels) == 4
    for leaf, remainder in zip(moduli, remainder_tree(levels)):
        assert remainder == math.prod(moduli) % leaf**2
