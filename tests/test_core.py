import math
import random

import gmpy2
import pytest
from Crypto.PublicKey import RSA
from Crypto.Util import number

from rsalab import core


def test_egcd_matches_gmpy2():
    rng = random.Random(1)
    for _ in range(200):
        a, b = rng.getrandbits(256), rng.getrandbits(200)
        g, x, y = core.egcd(a, b)
        assert g == gmpy2.gcd(a, b) and a * x + b * y == g
    assert core.egcd(0, 5)[0] == 5 and core.egcd(5, 0)[0] == 5


def test_modinv():
    rng = random.Random(2)
    for _ in range(200):
        a, m = rng.getrandbits(256), rng.getrandbits(256) | 1
        if math.gcd(a, m) == 1:
            assert core.modinv(a, m) == gmpy2.invert(a, m)
    with pytest.raises(ValueError):
        core.modinv(6, 9)


def test_iroot_matches_gmpy2():
    rng = random.Random(3)
    for k in (2, 3, 5, 17):
        for x in (0, 1, 7, 8, 9, rng.getrandbits(500), 12345**k, 12345**k - 1):
            assert core.iroot(x, k) == gmpy2.iroot(x, k)[0]


def test_primes_up_to():
    assert core.primes_up_to(30) == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    assert [core.primes_up_to(x) for x in (0, 1, 2, 3)] == [[], [], [2], [2, 3]]


def test_is_prime_small_numbers_exhaustively():
    assert [n for n in range(5000) if core.is_prime(n)] == core.primes_up_to(4999)


@pytest.mark.parametrize("n", [561, 41041, 3215031751, 3825123056546413051])
def test_is_prime_rejects_carmichael_and_strong_pseudoprimes(n):
    assert not core.is_prime(n)


def test_is_prime_matches_libraries_on_both_sides_of_the_limit():
    rng = random.Random(4)
    for bits in (64, 80, 82, 256):
        for _ in range(150):
            n = rng.getrandbits(bits) | 1
            assert core.is_prime(n) == gmpy2.is_prime(n) == bool(number.isPrime(n))
        p, q = core.random_prime(bits, rng), core.random_prime(bits, rng)
        assert not core.is_prime(p * q)


def test_random_prime_size_and_seed():
    for bits in (3, 12, 64, 256):
        p = core.random_prime(bits, random.Random(5))
        assert p.bit_length() == bits and gmpy2.is_prime(p)
        assert p == core.random_prime(bits, random.Random(5))


@pytest.mark.parametrize("bits", [24, 56, 101, 512, 1024])
def test_keygen(bits):
    key = core.keygen(bits, seed=6)
    assert key.n == key.p * key.q and key.n.bit_length() == bits
    assert key.e * key.d % ((key.p - 1) * (key.q - 1)) == 1
    assert key == core.keygen(bits, seed=6) != core.keygen(bits, seed=7)


def test_key_is_valid_for_pycryptodome():
    key = core.keygen(1024, seed=8)
    RSA.construct((key.n, key.e, key.d, key.p, key.q), consistency_check=True)


@pytest.mark.parametrize("gap", [0, 1000, 2**40, 2**125])
def test_keygen_close_primes(gap):
    key = core.keygen(256, seed=9, close_primes_gap=gap)
    # Prime gaps near 2^128 average ln(2^128) = 89; 5000 is far beyond any seen.
    assert gap <= abs(key.p - key.q) <= gap + 5000
    assert key.n.bit_length() == 256


def test_keygen_shared_prime_and_bad_options():
    first = core.keygen(256, seed=10)
    second = core.keygen(256, seed=11, shared_prime=first.p)
    assert math.gcd(first.n, second.n) == first.p
    with pytest.raises(ValueError):
        core.keygen(256, close_primes_gap=1, shared_prime=first.p)
    with pytest.raises(ValueError):
        core.keygen(256, close_primes_gap=2**128)
    with pytest.raises(ValueError):
        core.keygen(64, e=3, shared_prime=7)  # 3 divides 7 - 1


def test_keygen_small_d_is_below_wiener_bound():
    key = core.keygen_small_d(512, seed=12)
    assert 81 * key.d**4 < key.n
    assert core.decrypt(core.encrypt(99, key.public), key) == 99


def test_keygen_smooth():
    bound = 5000
    key = core.keygen_smooth(512, bound, seed=13)
    rest = key.p - 1
    for prime in core.primes_up_to(bound):
        while rest % prime == 0:
            rest //= prime
    assert rest == 1 and key.n.bit_length() == 512


def test_encrypt_decrypt_text():
    key = core.keygen(512, seed=14)
    m = core.text_to_int("clé faible ✓")
    c = core.encrypt(m, key.public)
    assert c == gmpy2.powmod(m, key.e, key.n)
    assert core.int_to_text(core.decrypt(c, key)) == "clé faible ✓"
    for bad in (-1, key.n):
        with pytest.raises(ValueError):
            core.encrypt(bad, key.public)
