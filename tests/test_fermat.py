import pytest

from rsalab.attacks.fermat import expected_iterations, fermat
from rsalab.core import keygen


def test_factors_close_primes_in_one_step():
    key = keygen(1024, seed=40, close_primes_gap=10**6)
    result = fermat(key.n)
    assert result.success and result.factors == (key.p, key.q) and result.iterations == 1


def test_iterations_match_theory():
    key = keygen(128, seed=41, close_primes_gap=2**40)
    result = fermat(key.n)
    assert result.success
    assert result.iterations == pytest.approx(
        expected_iterations(key.n, abs(key.p - key.q)), rel=0.01
    )


@pytest.mark.parametrize(("n", "factors"), [(49, (7, 7)), (15, (3, 5)), (14, (2, 7)), (33, (3, 11))])
def test_small_cases(n, factors):
    assert fermat(n).factors == factors


@pytest.mark.parametrize("n", [2, 3, 13, 101])
def test_primes_fail(n):
    assert fermat(n).reason == "n is prime"


def test_random_far_apart_primes_fail():
    n = keygen(256, seed=42).n
    result = fermat(n, max_iterations=1000)
    assert not result.success and result.iterations == 1000
    assert fermat(n, timeout=0.05).reason == "timeout"
