"""Plant every weakness, then check that triage finds it with the right attack."""

import json
import random

import pytest

from rsalab.cli import format_report, main
from rsalab.core import (
    encrypt,
    keygen,
    keygen_small_d,
    keygen_smooth,
    safe_prime,
    text_to_int,
)
from rsalab.samples import write_sample
from rsalab.triage import Challenge, challenge_from_mapping, load_challenges, triage

BITS = 256
TIMEOUT = 3.0  # enough for every intended winner; keeps the suite short


def build(weakness: str):
    """A challenge with exactly one planted weakness, and the attack that fits."""
    message = text_to_int("message test")
    if weakness == "healthy":
        key, expected = keygen(BITS, seed=100), None
    elif weakness == "close primes":
        key, expected = keygen(BITS, seed=101, close_primes_gap=2**32), "Fermat"
    elif weakness == "tiny factor":
        tiny = keygen(44, seed=102).p  # 22 bits, within trial division's reach
        key, expected = keygen(BITS, seed=103, shared_prime=tiny), "trial division"
    elif weakness == "small factor":
        # A 36-bit safe prime: p-1 = 2r with r prime, so p-1 cannot shortcut rho.
        small = safe_prime(36, random.Random(104))
        key, expected = keygen(BITS, seed=105, shared_prime=small), "Pollard rho"
    elif weakness == "smooth p-1":
        key, expected = keygen_smooth(BITS, 10_000, seed=106), "Pollard p-1"
    elif weakness == "small d":
        key, expected = keygen_small_d(BITS, seed=107), "Wiener"
    elif weakness == "small e":
        key, expected = keygen(BITS, e=3, seed=108), "small e without padding"
        message = text_to_int("court")  # m^3 < n
    else:
        raise ValueError(weakness)
    return key, Challenge(key.n, key.e, encrypt(message, key.public), name=weakness), expected, message


WEAKNESSES = ["close primes", "tiny factor", "small factor", "smooth p-1", "small d", "small e"]


@pytest.mark.parametrize("weakness", WEAKNESSES)
def test_triage_finds_each_planted_weakness(weakness):
    key, challenge, expected, message = build(weakness)
    report = triage(challenge, TIMEOUT)
    assert report.succeeded and report.winner == expected
    assert report.plaintext == message
    if weakness != "small e":  # the only attack that does not factor
        assert report.key.d == key.d and report.key.p * report.key.q == key.n
    assert format_report(report).count("REUSSITE") == 1


def test_triage_finds_a_shared_prime():
    sibling = keygen(BITS, seed=110)
    key = keygen(BITS, seed=111, shared_prime=sibling.p)
    message = text_to_int("partagé")
    challenge = Challenge(key.n, key.e, encrypt(message, key.public), (sibling.n,))
    report = triage(challenge, TIMEOUT)
    assert report.winner == "shared factor (batch GCD)" and report.plaintext == message


def test_a_healthy_key_resists_and_reports_every_failure():
    _, challenge, _, _ = build("healthy")
    report = triage(challenge, timeout=0.3)
    assert not report.succeeded and report.key is None and report.winner is None
    assert [a.attack for a in report.attempts] == [
        "trial division", "Fermat", "Pollard p-1", "Pollard rho", "Wiener",
        "small e without padding",
    ]
    assert all(not a.result.success for a in report.attempts)
    assert "Aucune attaque" in format_report(report)


def test_text_property_survives_binary_plaintext():
    key = keygen(BITS, seed=112, close_primes_gap=2**32)
    report = triage(Challenge(key.n, key.e, encrypt(key.n - 1, key.public)), TIMEOUT)
    assert report.plaintext == key.n - 1 and report.text is None


# --- Input parsing ------------------------------------------------------------


def test_parser_accepts_the_usual_spellings():
    challenge = challenge_from_mapping(
        {"modulus": "0x3f_41", "Public_Exponent": 3, "ciphertext": "12", "moduli": "7, 11"}
    )
    assert (challenge.n, challenge.e, challenge.c, challenge.others) == (0x3F41, 3, 12, (7, 11))
    with pytest.raises(ValueError):
        challenge_from_mapping({"n": 15})
    with pytest.raises(ValueError):
        challenge_from_mapping({"n": "abc", "e": 3})


def test_loads_json_and_csv(tmp_path):
    key, other = keygen(64, seed=113), keygen(64, seed=114)
    expected = [(key.n, key.e, 42, (other.n,)), (other.n, other.e, None, (key.n,))]

    json_path = tmp_path / "c.json"
    json_path.write_text(
        json.dumps([{"n": key.n, "e": key.e, "c": 42}, {"n": other.n, "e": other.e}]),
        encoding="utf-8",
    )
    csv_path = tmp_path / "c.csv"
    csv_path.write_text(
        f"n,e,c\n{key.n},{key.e},42\n{other.n},{other.e},\n", encoding="utf-8"
    )
    for path in (json_path, csv_path):
        loaded = load_challenges(path)
        assert [(c.n, c.e, c.c, c.others) for c in loaded] == expected

    single = tmp_path / "one.json"
    single.write_text(json.dumps({"n": key.n, "e": key.e}), encoding="utf-8")
    assert len(load_challenges(single)) == 1

    nested = tmp_path / "nested.json"
    nested.write_text(
        json.dumps({"moduli": [str(other.n)], "challenges": [{"n": key.n, "e": key.e}]}),
        encoding="utf-8",
    )
    assert load_challenges(nested)[0].others == (other.n,)


def test_cli_on_the_sample_file(tmp_path, capsys):
    path = write_sample(tmp_path / "sample.json", seed=115)
    assert main(["challenge", "--data", str(path), "--timeout", "3"]) == 0
    output = capsys.readouterr().out
    assert "7/8 clés cassées." in output
    for attack in ("Fermat", "shared factor (batch GCD)", "Pollard p-1", "Pollard rho",
                   "Wiener", "trial division", "small e without padding"):
        assert f"REUSSITE via : {attack}" in output


def test_cli_rejects_a_bad_file(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["challenge", "--data", str(bad)]) == 2
    assert main(["challenge", "--data", str(tmp_path / "missing.json")]) == 2
