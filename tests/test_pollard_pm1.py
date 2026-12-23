import random

import pytest

from rsalab.attacks.pollard_pm1 import pollard_pm1
from rsalab.core import is_prime, keygen, keygen_smooth, next_prime, primes_up_to


def test_breaks_a_smooth_key():
    bound = 2000
    key = keygen_smooth(512, bound, seed=70)
    result = pollard_pm1(key.n, b1=bound)
    assert result.success and result.factors == tuple(sorted((key.p, key.q)))


def prime_with_one_large_factor(bits, bound, large, rng):
    """Prime p with p - 1 = (product of distinct primes <= bound) * large."""
    primes = [p for p in primes_up_to(bound) if p > 2]
    while True:
        product = 2 * large
        for prime in rng.sample(primes, len(primes)):
            if (product * prime).bit_length() <= bits:
                product *= prime
        if is_prime(product + 1):
            return product + 1


def test_stage_two_catches_one_larger_prime():
    # p - 1 is 500-powersmooth except for one prime factor of about 2^16.
    bound, large = 500, next_prime(60_000)
    rng = random.Random(71)
    p = prime_with_one_large_factor(64, bound, large, rng)
    key = keygen(256, seed=72, shared_prime=p)
    assert not pollard_pm1(key.n, b1=bound, b2=None).success  # stage 1 alone
    result = pollard_pm1(key.n, b1=bound, b2=100_000)  # stage 2 reaches r
    assert result.success and p in result.factors


def test_fails_on_a_random_key():
    key = keygen(512, seed=73)
    result = pollard_pm1(key.n, b1=3000, b2=None)
    assert not result.success and "not 3000-smooth" in result.reason


def test_stops_cleanly():
    key = keygen(512, seed=73)
    capped = pollard_pm1(key.n, b1=10**6, max_iterations=50)
    assert not capped.success and capped.iterations == 50
    assert pollard_pm1(key.n, b1=10**7, timeout=0.2).reason == "timeout"


def test_detects_an_even_modulus():
    assert pollard_pm1(2 * 7).factors == (2, 7)


@pytest.mark.parametrize("bound", [100, 1000])
def test_smooth_prime_is_really_smooth(bound):
    key = keygen_smooth(256, bound, seed=74)
    rest = key.p - 1
    for prime in primes_up_to(bound):
        while rest % prime == 0:
            rest //= prime
    assert rest == 1
