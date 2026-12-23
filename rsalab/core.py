"""RSA building blocks: modular arithmetic, primality, key generation, encryption.

RSA in one paragraph: pick two primes p and q, publish n = p*q and an exponent e
coprime to phi(n) = (p-1)(q-1). The private exponent is d = e^-1 mod phi(n).
Euler's theorem gives m^(e*d) = m (mod n), so c = m^e is undone by c^d. Anyone
who factors n can compute phi(n), hence d: the security rests on factoring.

The generators use a *seeded, non-cryptographic* RNG on purpose, so that every
key of the lab is reproducible. Never use them for real keys.
"""

import math
import random
from dataclasses import dataclass

# The first 13 primes. Used as Miller-Rabin bases, they give a proven
# (deterministic) answer below MR_DETERMINISTIC_LIMIT (Sorenson & Webster, 2015).
MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
MR_DETERMINISTIC_LIMIT = 3_317_044_064_679_887_385_961_981

# Each random round misses a composite with probability <= 1/4: 40 rounds <= 2^-80.
MR_ROUNDS = 40

DEFAULT_E = 65537  # 2^16 + 1, the usual public exponent: prime, only two bits set


@dataclass(frozen=True)
class PublicKey:
    """Modulus n and public exponent e."""

    n: int
    e: int


@dataclass(frozen=True)
class PrivateKey:
    """Full private key. p and q are kept so that attacks can be checked."""

    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)


# --- Arithmetic ---------------------------------------------------------------


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid: return (g, x, y) with a*x + b*y = g = gcd(a, b).

    Invariant: each remainder r_i is kept together with x_i, y_i such that
    a*x_i + b*y_i = r_i. The last non-zero remainder is the gcd. O(log min(a, b))
    division steps.
    """
    r0, r1, x0, x1, y0, y1 = a, b, 1, 0, 0, 1
    while r1:
        quotient = r0 // r1
        r0, r1 = r1, r0 - quotient * r1
        x0, x1 = x1, x0 - quotient * x1
        y0, y1 = y1, y0 - quotient * y1
    return r0, x0, y0


def modinv(a: int, m: int) -> int:
    """Inverse of a modulo m: from a*x + m*y = 1 follows a*x = 1 (mod m).

    Raises ValueError when gcd(a, m) != 1, in which case no inverse exists.
    """
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("a is not invertible modulo m")
    return x % m


def iroot(x: int, k: int) -> int:
    """Floor of the k-th root of x >= 0, by bisection on integers.

    x < 2^bits implies x^(1/k) < 2^ceil(bits/k), which bounds the search.
    """
    low, high = 0, 1 << -(-x.bit_length() // k)  # invariant: low^k <= x < high^k
    if x < 1:
        return 0
    while high - low > 1:
        middle = (low + high) // 2
        if middle**k <= x:
            low = middle
        else:
            high = middle
    return low


def primes_up_to(limit: int) -> list[int]:
    """Sieve of Eratosthenes: cross out multiples of each prime p from p^2 on."""
    is_candidate = bytearray([1]) * (limit + 1)
    is_candidate[:2] = bytes(min(2, limit + 1))
    for i in range(2, math.isqrt(max(limit, 0)) + 1):
        if is_candidate[i]:
            is_candidate[i * i :: i] = bytes(len(range(i * i, limit + 1, i)))
    return [i for i, flag in enumerate(is_candidate) if flag]


# --- Primality ----------------------------------------------------------------

# Trial division by a few small primes rejects most random odd candidates before
# the far more expensive Miller-Rabin exponentiation. 1000 is a rough optimum.
SMALL_PRIMES = primes_up_to(1000)


def miller_rabin_round(n: int, a: int) -> bool:
    """One Miller-Rabin round: False proves that the odd number n is composite.

    Write n - 1 = 2^s * t with t odd. If n is prime, 1 has only the square roots
    +1 and -1, so the sequence a^t, a^(2t), ..., a^(2^s * t) = 1 must either start
    at 1 or contain -1. Any other behaviour exposes a composite number.
    """
    s = ((n - 1) & -(n - 1)).bit_length() - 1
    x = pow(a, (n - 1) >> s, n)
    if x in (1, n - 1):
        return True
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


def is_prime(n: int, rounds: int = MR_ROUNDS) -> bool:
    """Primality test: proven below MR_DETERMINISTIC_LIMIT, probabilistic above.

    Above the limit, `rounds` random bases leave an error probability of at most
    4^-rounds. Bases come from an RNG seeded with n, to stay reproducible.
    """
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    if n < MR_DETERMINISTIC_LIMIT:
        return all(miller_rabin_round(n, a) for a in MR_BASES)
    rng = random.Random(n)
    return all(miller_rabin_round(n, rng.randrange(2, n - 1)) for _ in range(rounds))


def random_prime(bits: int, rng: random.Random) -> int:
    """Random prime of exactly `bits` bits whose two top bits are set.

    Two such primes are >= 3/4 of their maximum, so their product is >= 9/16 of
    its own: the modulus always has the requested size. By the prime number
    theorem about one odd candidate in 0.35 * bits is prime.
    """
    if bits < 3:
        raise ValueError("a prime with its two top bits set needs at least 3 bits")
    top_bits = 0b11 << (bits - 2)
    while True:
        candidate = rng.getrandbits(bits) | top_bits | 1
        if is_prime(candidate):
            return candidate


def next_prime(n: int) -> int:
    """Smallest prime strictly greater than n."""
    candidate = n + 1
    while not is_prime(candidate):
        candidate += 1
    return candidate


# --- Key generation -----------------------------------------------------------


def key_from_primes(p: int, q: int, e: int) -> PrivateKey:
    """Assemble a key. Raises ValueError if e is not invertible modulo phi(n)."""
    return PrivateKey(p * q, e, modinv(e, (p - 1) * (q - 1)), p, q)


def keygen(
    bits: int,
    e: int = DEFAULT_E,
    seed: int | None = None,
    close_primes_gap: int | None = None,
    shared_prime: int | None = None,
) -> PrivateKey:
    """Generate a `bits`-bit RSA key, healthy or with one planted weakness.

    close_primes_gap: q is the first prime after p + gap, so |p-q| is about gap
        (off by a prime gap, ln(p) on average). Weak against Fermat.
    shared_prime: use this prime as p; another key built on the same prime is
        then broken by a single gcd.
    """
    if close_primes_gap is not None and shared_prime is not None:
        raise ValueError("choose one weakness at a time")
    rng = random.Random(seed)
    p_bits = shared_prime.bit_length() if shared_prime else bits // 2
    if close_primes_gap is not None and not 0 <= close_primes_gap <= 1 << (p_bits - 3):
        raise ValueError("gap too large for two primes of the same size")
    while True:
        p = shared_prime or random_prime(p_bits, rng)
        if close_primes_gap is None:
            q = random_prime(bits - p_bits, rng)
        else:
            q = next_prime(p + close_primes_gap)
        if p == q or (p * q).bit_length() > bits or math.gcd(e, (p - 1) * (q - 1)) != 1:
            if shared_prime and math.gcd(e, p - 1) != 1:
                raise ValueError("e is not coprime to shared_prime - 1")
            continue
        return key_from_primes(p, q, e)


def generate_batch(
    count: int,
    bits: int,
    shared_primes: int = 0,
    seed: int | None = None,
) -> tuple[list[PrivateKey], list[tuple[int, int]]]:
    """A batch of `count` keys, `shared_primes` of which reuse a prime.

    Returns the keys and the ground truth: the sorted index pairs sharing a
    prime. Each weak prime is planted in exactly two keys, so the number of
    affected keys is 2 * shared_primes.
    """
    if 2 * shared_primes > count:
        raise ValueError("not enough keys to plant that many shared primes")
    rng = random.Random(seed)
    keys = [keygen(bits, seed=rng.getrandbits(64)) for _ in range(count)]
    victims = rng.sample(range(count), 2 * shared_primes)
    truth = []
    for first, second in zip(victims[::2], victims[1::2]):
        keys[second] = keygen(bits, seed=rng.getrandbits(64), shared_prime=keys[first].p)
        truth.append(tuple(sorted((first, second))))
    return keys, sorted(truth)


def keygen_small_d(bits: int, seed: int | None = None) -> PrivateKey:
    """Key with a private exponent small enough for Wiener's attack.

    Wiener needs d < n^(1/4) / 3. As n >= 2^(bits-1), a d of bits/4 - 2 bits is
    always below that bound. d is chosen first and e = d^-1 mod phi(n) follows,
    so e is about as large as n: that is the visible symptom of the weakness.
    """
    rng = random.Random(seed)
    key = keygen(bits, seed=rng.getrandbits(64))
    phi = (key.p - 1) * (key.q - 1)
    while True:
        d = random_prime(bits // 4 - 2, rng)
        if math.gcd(d, phi) == 1:
            return PrivateKey(key.n, modinv(d, phi), d, key.p, key.q)


def powersmooth_caps(bound: int) -> dict[int, int]:
    """For each prime r <= bound, the largest exponent a with r^a <= bound."""
    caps = {}
    for prime in primes_up_to(bound):
        exponent = 0
        while prime ** (exponent + 1) <= bound:
            exponent += 1
        caps[prime] = exponent
    return caps


def smooth_prime(bits: int, bound: int, rng: random.Random) -> int:
    """Prime p of `bits` bits whose p - 1 is `bound`-powersmooth.

    Smooth means every prime factor of p - 1 is <= bound; *powersmooth* asks
    more: every prime *power* dividing p - 1 is <= bound. Pollard p-1 needs the
    second, because the exponent it builds carries each prime r only up to
    r^floor(log_r bound), so that is what this generator guarantees.

    p - 1 is grown by random primes, each kept under its own exponent cap, until
    it lands in the window that fixes the size of p and its two top bits. The
    largest p - 1 reachable is prod_r r^cap_r, which bounds `bits` from above:
    beyond it the function raises ValueError instead of searching forever.
    """
    caps = powersmooth_caps(bound)
    if not caps:
        raise ValueError("bound is too small: no prime below it")
    low, high = 0b11 << (bits - 2), (1 << bits) - 1  # p - 1 must land in [low, high)
    reachable = math.prod(prime**cap for prime, cap in caps.items())
    if reachable < low:
        raise ValueError(
            f"a {bound}-powersmooth p-1 cannot reach {bits} bits "
            f"(at most {reachable.bit_length()})"
        )
    while True:
        product, used = 2, {2: 1}
        while product < low:
            usable = [
                prime
                for prime, cap in caps.items()
                if used.get(prime, 0) < cap and product * prime < high
            ]
            if not usable:
                break  # stuck below the window: start over
            prime = rng.choice(usable)
            product *= prime
            used[prime] = used.get(prime, 0) + 1
        if product >= low and is_prime(product + 1):
            return product + 1


def safe_prime(bits: int, rng: random.Random) -> int:
    """Prime p of `bits` bits with (p-1)/2 prime: the textbook "strong prime".

    Its p - 1 has the single large factor (p-1)/2, so Pollard p-1 is powerless.
    Used in the lab to isolate attacks that must not be solved by p-1.
    """
    while True:
        candidate = random_prime(bits - 1, rng)
        if is_prime(2 * candidate + 1):
            return 2 * candidate + 1


def keygen_smooth(
    bits: int, bound: int, e: int = DEFAULT_E, seed: int | None = None
) -> PrivateKey:
    """Key whose p - 1 is `bound`-smooth: weak against Pollard p-1."""
    rng = random.Random(seed)
    while True:
        p = smooth_prime(bits // 2, bound, rng)
        if math.gcd(e, p - 1) == 1:
            return keygen(bits, e, rng.getrandbits(64), shared_prime=p)


# --- Textbook RSA -------------------------------------------------------------


def encrypt(m: int, key: PublicKey) -> int:
    """Textbook RSA, c = m^e mod n. No padding: deterministic and malleable."""
    if not 0 <= m < key.n:
        raise ValueError("message must satisfy 0 <= m < n")
    return pow(m, key.e, key.n)


def decrypt(c: int, key: PrivateKey) -> int:
    """m = c^d mod n, because e*d = 1 (mod phi(n))."""
    return pow(c, key.d, key.n)


def text_to_int(text: str) -> int:
    """UTF-8 bytes read as one big-endian integer."""
    return int.from_bytes(text.encode("utf-8"), "big")


def int_to_text(m: int) -> str:
    """Inverse of text_to_int. Raises UnicodeDecodeError if m is not UTF-8 text."""
    return m.to_bytes((m.bit_length() + 7) // 8, "big").decode("utf-8")
