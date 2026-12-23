import pytest

from rsalab.core import keygen
from rsalab.recover import recover


def test_recover_rebuilds_the_key_from_either_prime():
    key = keygen(512, seed=20)
    assert recover(key.n, key.e, key.p) == key
    assert recover(key.n, key.e, key.q).d == key.d


def test_recover_handles_a_square_modulus():
    p = keygen(128, seed=21).p
    key = recover(p * p, 65537, p)
    assert pow(pow(1234, key.e, key.n), key.d, key.n) == 1234


def test_recover_rejects_bad_input():
    key = keygen(128, seed=22)
    for bad in (1, key.n, key.p + 2):
        with pytest.raises(ValueError):
            recover(key.n, key.e, bad)
    with pytest.raises(ValueError):  # three primes
        recover(3 * key.n, key.e, 3)
    with pytest.raises(ValueError):  # e = 2 is never invertible modulo an even phi
        recover(key.n, 2, key.p)
