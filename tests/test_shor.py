import random

import pytest

from rsalab.attacks.shor import (
    MAX_SIMULATED_BITS,
    measure_period_register,
    order_from_measurement,
    shor,
)
from rsalab.core import keygen


def brute_force_order(a: int, n: int) -> int:
    r, power = 1, a % n
    while power != 1:
        r, power = r + 1, power * a % n
    return r


def test_measurements_of_7_mod_15_are_multiples_of_q_over_r():
    """Order 4 divides Q = 256 exactly: only y in {0, 64, 128, 192} can occur."""
    rng = random.Random(1)
    outcomes = {measure_period_register(7, 15, rng)[0] for _ in range(60)}
    assert outcomes == {0, 64, 128, 192}


def test_recovered_orders_are_correct():
    """Whenever post-processing returns an order, it is the true order."""
    rng = random.Random(2)
    n = 221  # 13 * 17
    found = 0
    for _ in range(30):
        a = rng.randrange(2, n - 1)
        if a % 13 == 0 or a % 17 == 0:
            continue
        y, q = measure_period_register(a, n, rng)
        r = order_from_measurement(y, q, a, n)
        if r is not None:
            found += 1
            assert r == brute_force_order(a, n)
    assert found >= 10  # success probability per run is well above 1/3


@pytest.mark.parametrize("n", [15, 21, 33, 35, 91, 143, 221, 323, 437, 899])
def test_factors_small_semiprimes(n):
    result = shor(n, seed=n)
    p, q = result.factors
    assert result.success and p * q == n and 1 < p <= q < n


def test_factors_a_toy_rsa_key():
    key = keygen(MAX_SIMULATED_BITS, seed=70)
    assert shor(key.n, seed=70).factors == tuple(sorted((key.p, key.q)))


def test_reproducible_with_a_seed():
    """Same seed, same random a's and measurements (only the timing differs)."""
    assert shor(899, seed=5).factors == shor(899, seed=5).factors
    assert shor(899, seed=5).iterations == shor(899, seed=5).iterations


@pytest.mark.parametrize(
    "n, factors", [(2, None), (4, (2, 2)), (100, (2, 50)), (243, (3, 81)), (169, (13, 13))]
)
def test_classical_cases(n, factors):
    """Even numbers and prime powers are split before any quantum step."""
    result = shor(n)
    assert result.factors == factors and result.iterations == 0


def test_rejects_primes_and_out_of_reach_moduli():
    assert shor(101).reason == "n is prime"
    big = shor(keygen(64, seed=71).n)
    assert not big.success and "quantum computer is needed" in big.reason


def test_stops_cleanly():
    capped = shor(899, max_iterations=0)
    assert not capped.success and capped.reason == "iteration limit reached"
