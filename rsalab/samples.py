"""Generate a sample challenge file, so the pipeline can be run end to end.

The sample holds one key per planted weakness plus one solid key, in the JSON
format read by rsalab.triage.load_challenges. Sizes are kept small enough for
every attack to finish in seconds.
"""

import json
import random
from pathlib import Path

from rsalab.core import (
    encrypt,
    keygen,
    keygen_small_d,
    keygen_smooth,
    safe_prime,
    text_to_int,
)

# Sized so that every attack succeeds in seconds: a 2^32 gap for Fermat, a
# 22-bit prime within reach of trial division, a 36-bit one for rho (~2^18
# steps), a 10^4-smooth p-1, and e = 3 on a message small enough that m^3 < n.
SAMPLE_BITS = 256
FERMAT_GAP = 2**32
SMOOTH_BOUND = 10_000
TINY_FACTOR_BITS = 22
SMALL_FACTOR_BITS = 36
MESSAGES = {
    "cle_saine": "cle robuste",
    "primes_proches": "ecart trop faible",
    "prime_partage": "RNG defaillant",
    "p_moins_1_friable": "prime non robuste",
    "facteur_minuscule": "facteur de 22 bits",
    "petit_facteur": "facteur de 36 bits",
    "petit_d": "exposant prive minuscule",
    "petit_e_sans_padding": "sans pad",  # 8 octets: m^3 reste sous un n de 256 bits
}


def sample_challenges(seed: int = 2026) -> tuple[list[dict], list[str]]:
    """One dict per challenge, each with a different (undisclosed) weakness."""
    healthy = keygen(SAMPLE_BITS, seed=seed)
    sibling = keygen(SAMPLE_BITS, seed=seed + 1)
    items = {
        "cle_saine": healthy,
        "primes_proches": keygen(SAMPLE_BITS, seed=seed + 2, close_primes_gap=FERMAT_GAP),
        "prime_partage": keygen(SAMPLE_BITS, seed=seed + 3, shared_prime=sibling.p),
        "p_moins_1_friable": keygen_smooth(SAMPLE_BITS, SMOOTH_BOUND, seed=seed + 4),
        "facteur_minuscule": keygen(
            SAMPLE_BITS, seed=seed + 5, shared_prime=keygen(2 * TINY_FACTOR_BITS, seed=seed + 9).p
        ),
        # A safe prime: p-1 = 2r with r prime, so only rho can reach this factor.
        "petit_facteur": keygen(
            SAMPLE_BITS, seed=seed + 6,
            shared_prime=safe_prime(SMALL_FACTOR_BITS, random.Random(seed + 10)),
        ),
        "petit_d": keygen_small_d(SAMPLE_BITS, seed=seed + 7),
        "petit_e_sans_padding": keygen(SAMPLE_BITS, e=3, seed=seed + 8),
    }
    challenges = []
    for name, key in items.items():
        message = text_to_int(MESSAGES[name])
        challenges.append(
            {
                "name": name,
                "n": str(key.n),
                "e": str(key.e),
                "c": str(encrypt(message, key.public)),
            }
        )
    # The sibling modulus is the haystack in which the shared prime is found.
    return challenges, [str(sibling.n)]


def write_sample(path: str | Path, seed: int = 2026) -> Path:
    """Write the sample file and return its path."""
    challenges, moduli = sample_challenges(seed)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "comment": "Jeu d'essai du lab : une faiblesse par clé, plus une clé saine.",
        "moduli": moduli,
        "challenges": challenges,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
