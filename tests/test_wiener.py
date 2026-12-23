from fractions import Fraction

import pytest

from rsalab.attacks.wiener import continued_fraction, convergents, wiener
from rsalab.core import keygen, keygen_small_d


def test_continued_fraction_and_convergents_are_exact():
    # 649/200 = [3; 4, 12, 4], the textbook example.
    assert continued_fraction(649, 200) == [3, 4, 12, 4]
    assert list(convergents([3, 4, 12, 4]))[-1] == (649, 200)
    for numerator, denominator in ((355, 113), (1, 7), (12345, 6789)):
        quotients = continued_fraction(numerator, denominator)
        assert all(
            Fraction(h, k) == Fraction(numerator, denominator)
            for h, k in list(convergents(quotients))[-1:]
        )


@pytest.mark.parametrize("bits", [256, 512, 1024])
def test_breaks_a_small_d_key(bits):
    key = keygen_small_d(bits, seed=80 + bits)
    result = wiener(key.n, key.e)
    assert result.success and result.factors == tuple(sorted((key.p, key.q)))


def test_fails_on_a_normal_key():
    key = keygen(512, seed=81)
    result = wiener(key.n, key.e)
    assert not result.success and "d is not small" in result.reason
    assert result.iterations < 2000  # only O(log n) convergents exist


def test_stops_cleanly():
    key = keygen(512, seed=82)
    assert wiener(key.n, key.e, max_iterations=3).iterations == 3
