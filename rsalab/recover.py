"""From one prime factor to the whole private key.

Knowing p gives q = n/p, then phi(n) = (p-1)(q-1), then d = e^-1 mod phi(n).
Each step is cheap (polynomial time): factoring n is the only hard part of
breaking RSA this way.
"""

from rsalab.core import PrivateKey, decrypt, encrypt, is_prime, modinv

TEST_MESSAGE = 42  # any 1 < m < n works to check that decryption undoes encryption


def recover(n: int, e: int, p: int) -> PrivateKey:
    """Rebuild and verify the private key from n, e and a prime factor p.

    If p = q the totient is p(p-1), not (p-1)^2. Raises ValueError when p is not
    a proper prime factor, when n/p is not prime, or when e is not invertible.
    """
    if not 1 < p < n or n % p:
        raise ValueError("p is not a proper factor of n")
    q = n // p
    if not (is_prime(p) and is_prime(q)):
        raise ValueError("n is not a product of two primes")
    phi = p * (p - 1) if p == q else (p - 1) * (q - 1)
    key = PrivateKey(n, e, modinv(e, phi), p, q)
    message = TEST_MESSAGE % n
    if decrypt(encrypt(message, key.public), key) != message:
        raise ValueError("recovered key does not decrypt the test message")
    return key
