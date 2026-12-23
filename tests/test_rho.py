import pytest

from rsalab.attacks.rho import pollard_rho
from rsalab.core import keygen, primes_up_to


def test_factors_a_small_modulus():
    key = keygen(64, seed=60)
    result = pollard_rho(key.n)
    assert result.success and result.factors == tuple(sorted((key.p, key.q)))


def test_finds_a_small_factor_inside_a_large_modulus():
    small = keygen(48, seed=61).p  # a 24-bit prime: about 2^12 steps
    key = keygen(512, seed=62, shared_prime=small)
    result = pollard_rho(key.n)
    assert result.success and small in result.factors


def test_agrees_with_the_sieve_on_small_numbers():
    """Rho must split every composite below 500, given the right walk."""
    primes = set(primes_up_to(500))
    for n in range(4, 500):
        result = pollard_rho(n, max_iterations=100_000)
        if result.success:
            p, q = result.factors
            assert p * q == n and p > 1 and n not in primes
            continue
        if n in primes:
            continue
        # On tiny moduli the walk can cycle before a collision shows up: the
        # reason must say so, and another c must then work.
        assert "retry with another c" in result.reason
        assert any(pollard_rho(n, c=c).success for c in range(2, 6))


def test_stops_cleanly():
    n = keygen(256, seed=63).n  # both factors near 2^128: out of reach
    capped = pollard_rho(n, max_iterations=5000)
    assert not capped.success and capped.iterations == 5000
    assert pollard_rho(n, timeout=0.05).reason == "timeout"


@pytest.mark.parametrize("n", [2, 4, 100])
def test_even_moduli(n):
    assert pollard_rho(n).factors == (2, n // 2) if n > 2 else True
