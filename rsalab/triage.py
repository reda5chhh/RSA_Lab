"""Triage of a key whose weakness is unknown.

Attacks are run cheapest-first, each under its own time limit, so that a key
with an obvious flaw falls in milliseconds and a solid key costs a bounded
amount of time overall. The order follows the cost of a *success*, not of a
failure: a tiny factor or close primes cost nothing to check, while rho pays
sqrt(p) and comes last among the factoring attacks.

The report keeps the failures too: knowing that Fermat and p-1 failed is itself
information about the key, and it is what the final write-up needs.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from rsalab.attacks import AttackResult, small_e_root
from rsalab.attacks.fermat import fermat
from rsalab.attacks.gcd import batch_gcd
from rsalab.attacks.pollard_pm1 import pollard_pm1
from rsalab.attacks.rho import pollard_rho
from rsalab.attacks.trial import trial_division
from rsalab.attacks.wiener import wiener
from rsalab.core import PrivateKey, decrypt, int_to_text
from rsalab.recover import recover

# Default per-attack budget. Trial division and Fermat are capped by iterations
# as well, since their steps are cheap enough that the clock dominates.
DEFAULT_TIMEOUT = 10.0
TRIAL_ITERATIONS = 2_000_000  # tests divisors up to about 6 million
SMOOTHNESS_B1 = 100_000


@dataclass(frozen=True)
class Challenge:
    """One key to break: the public key, maybe a ciphertext and sibling moduli."""

    n: int
    e: int
    c: int | None = None
    others: tuple[int, ...] = ()
    name: str = "challenge"


@dataclass(frozen=True)
class Attempt:
    """One attack tried against the challenge."""

    attack: str
    note: str
    result: AttackResult


@dataclass
class TriageReport:
    """Outcome of the whole triage."""

    challenge: Challenge
    attempts: list[Attempt] = field(default_factory=list)
    key: PrivateKey | None = None
    plaintext: int | None = None
    winner: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.key is not None or self.plaintext is not None

    @property
    def text(self) -> str | None:
        """The plaintext decoded as UTF-8, or None if it is not text."""
        if self.plaintext is None:
            return None
        try:
            return int_to_text(self.plaintext)
        except (UnicodeDecodeError, OverflowError):
            return None


def _shared_factor(challenge: Challenge, timeout: float) -> AttackResult:
    """Batch GCD of the challenge modulus against the sibling moduli."""
    from rsalab.attacks import Budget

    budget = Budget(timeout=timeout)
    moduli = [challenge.n, *challenge.others]
    found = [f for f in batch_gcd(moduli) if f.index == 0]
    if found:
        return budget.found(challenge.n, found[0].p, len(moduli))
    return budget.failed(len(moduli), "no prime shared with the other moduli")


def attacks(challenge: Challenge, timeout: float) -> list[tuple[str, str, Callable[[], AttackResult]]]:
    """The attack pipeline, cheapest first: (name, what it exploits, run)."""
    pipeline = [
        (
            "trial division",
            "a small prime factor",
            lambda: trial_division(challenge.n, TRIAL_ITERATIONS, timeout),
        ),
        ("Fermat", "p and q close together", lambda: fermat(challenge.n, timeout=timeout)),
    ]
    if challenge.others:
        pipeline.append(
            (
                "shared factor (batch GCD)",
                "a prime shared with another key",
                lambda: _shared_factor(challenge, timeout),
            )
        )
    pipeline += [
        (
            "Pollard p-1",
            "p-1 with only small prime factors",
            lambda: pollard_pm1(challenge.n, SMOOTHNESS_B1, timeout=timeout),
        ),
        ("Pollard rho", "a factor within reach of sqrt(p) steps",
         lambda: pollard_rho(challenge.n, timeout=timeout)),
        ("Wiener", "a private exponent d below n^(1/4)/3",
         lambda: wiener(challenge.n, challenge.e, timeout=timeout)),
    ]
    if challenge.c is not None:
        pipeline.append(
            (
                "small e without padding",
                "m^e smaller than n, so c has an exact e-th root",
                lambda: small_e_root(challenge.n, challenge.e, challenge.c, timeout=timeout),
            )
        )
    return pipeline


def triage(challenge: Challenge, timeout: float = DEFAULT_TIMEOUT) -> TriageReport:
    """Run every attack until one succeeds; always return the full report."""
    report = TriageReport(challenge)
    for name, note, run in attacks(challenge, timeout):
        result = run()
        report.attempts.append(Attempt(name, note, result))
        if not result.success:
            continue
        report.winner = name
        if result.factors:
            report.key = recover(challenge.n, challenge.e, result.factors[0])
            if challenge.c is not None:
                report.plaintext = decrypt(challenge.c, report.key)
        else:  # small e: the message is recovered without factoring
            report.plaintext = result.message
        return report
    return report


# --- Input files --------------------------------------------------------------


def _as_int(value: object, field_name: str) -> int:
    """Accept decimal int or string, or a 0x-prefixed hexadecimal string."""
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an integer")
    if isinstance(value, int):
        return value
    text = str(value).strip().replace("_", "").replace(" ", "")
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError as error:
        raise ValueError(f"{field_name} is not an integer: {value!r}") from error


def challenge_from_mapping(data: dict, name: str = "challenge") -> Challenge:
    """Build a Challenge from a dict, tolerating the usual field spellings."""
    lower = {str(k).strip().lower(): v for k, v in data.items()}

    def pick(*names):
        for key in names:
            if lower.get(key) not in (None, ""):
                return lower[key]
        return None

    modulus, exponent = pick("n", "modulus"), pick("e", "exponent", "public_exponent")
    if modulus is None or exponent is None:
        raise ValueError(f"missing n or e among the fields {sorted(lower)}")
    ciphertext = pick("c", "ciphertext", "cipher")
    others = pick("others", "other_moduli", "moduli", "batch") or []
    if isinstance(others, str):
        others = [part for part in others.replace(";", ",").split(",") if part.strip()]
    return Challenge(
        _as_int(modulus, "n"),
        _as_int(exponent, "e"),
        None if ciphertext is None else _as_int(ciphertext, "c"),
        tuple(_as_int(o, "others") for o in others),
        str(pick("name", "id", "label") or name),
    )


def load_challenges(path: str | Path) -> list[Challenge]:
    """Read challenges from JSON (object or list) or CSV (one row per key).

    A JSON file may also hold {"challenges": [...], "moduli": [...]}, in which
    case the shared modulus list is attached to every challenge that has none.
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".csv":
        import csv

        rows = list(csv.DictReader(text.splitlines()))
        if not rows:
            raise ValueError(f"{path} holds no data row")
        return _with_siblings(
            [challenge_from_mapping(row, f"ligne {i + 1}") for i, row in enumerate(rows)]
        )
    data = json.loads(text)
    shared: list = []
    if isinstance(data, dict) and any(
        key in data for key in ("challenges", "keys", "items")
    ):
        shared = data.get("moduli") or data.get("other_moduli") or []
        data = data.get("challenges") or data.get("keys") or data.get("items")
    items = data if isinstance(data, list) else [data]
    challenges = [
        challenge_from_mapping(item, f"clé {i + 1}") for i, item in enumerate(items)
    ]
    if shared:
        pool = tuple(_as_int(m, "moduli") for m in shared)
        challenges = [
            c if c.others else Challenge(c.n, c.e, c.c, tuple(m for m in pool if m != c.n), c.name)
            for c in challenges
        ]
    return _with_siblings(challenges)


def _with_siblings(challenges: list[Challenge]) -> list[Challenge]:
    """Several keys in one file are siblings: let each one see the others."""
    if len(challenges) < 2 or any(c.others for c in challenges):
        return challenges
    every = [c.n for c in challenges]
    return [
        Challenge(c.n, c.e, c.c, tuple(m for m in every if m != c.n), c.name)
        for c in challenges
    ]
