import pytest

from rsalab.attacks.trial import WHEELS, trial_division
from rsalab.core import keygen, primes_up_to


@pytest.mark.parametrize("wheel", WHEELS)
def test_factors_small_moduli(wheel):
    key = keygen(32, seed=30)
    result = trial_division(key.n, wheel=wheel)
    assert result.success and result.factors == tuple(sorted((key.p, key.q)))
    assert result.elapsed >= 0


@pytest.mark.parametrize("wheel", WHEELS)
def test_agrees_with_the_sieve(wheel):
    primes = set(primes_up_to(2000))
    for n in range(2, 2000):
        result = trial_division(n, wheel=wheel)
        assert result.success == (n not in primes)
        if result.success:
            p, q = result.factors
            assert p * q == n and p in primes


def test_wheels_skip_candidates():
    n = keygen(32, seed=31).n
    every, odd, six = (trial_division(n, wheel=w).iterations for w in WHEELS)
    assert odd == pytest.approx(every / 2, rel=0.01)
    assert six == pytest.approx(every / 3, rel=0.01)


def test_stops_cleanly():
    n = keygen(512, seed=32).n
    capped = trial_division(n, max_iterations=1000)
    assert not capped.success and capped.iterations == 1000 and capped.factors is None
    late = trial_division(n, timeout=0.05)
    assert late.reason == "timeout" and late.elapsed < 1


def test_unknown_wheel():
    with pytest.raises(ValueError):
        trial_division(15, wheel="nope")
