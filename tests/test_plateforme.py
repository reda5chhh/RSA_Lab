"""Tests of the interactive platform (demo/plateforme.py), run headless."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "demo" / "plateforme.py")
TIMEOUT = 120  # seconds per script run; the Shor run takes a few seconds
# Labels of the platform, and the attack each one must fall to by default.
WEAK_KEYS = {
    "p et q trop proches": "Fermat",
    "p minuscule": "Division d'essai",
    "p assez petit": "Pollard ρ",
    "p − 1 trop simple": "Pollard p − 1",
    "Clé privée trop petite": "Wiener",
    "Message sans protection": "Racine e-ième",
    "Premier déjà utilisé": "Premier partagé (PGCD)",
}


def open_app(**state: object) -> AppTest:
    """The page as first displayed, then with the given widget values."""
    app = AppTest.from_file(APP, default_timeout=TIMEOUT).run()
    for key, value in state.items():
        app.session_state[key] = value
    return app.run()


@pytest.mark.parametrize(("weakness", "attack"), WEAK_KEYS.items())
def test_each_weak_key_falls_to_its_attack(weakness: str, attack: str) -> None:
    app = open_app(weakness=weakness, message="rendezvous")
    app.button(key="attack").click().run()
    assert not app.exception
    assert any(f"avec l'attaque {attack}," in s.value for s in app.success)
    assert app.metric[0].value == "rendezvous"


def test_trying_every_attack_on_a_healthy_key_fails() -> None:
    app = open_app(weakness="Aucun défaut")
    next(s for s in app.slider if s.label.startswith("Temps maximal")).set_value(1).run()
    app.button(key="attack").click().run()
    assert not app.exception and not app.metric
    assert any("La clé a résisté" in i.value for i in app.info)


@pytest.mark.parametrize("weakness", ["p et q trop proches", "Message sans protection"])
def test_a_message_too_long_for_the_key_is_explained(weakness: str) -> None:
    app = open_app(weakness=weakness, message="é" * 20)  # 40 bytes: above 256 bits
    assert not app.exception
    assert any("trop long" in w.value for w in app.warning)


def test_step_by_step_examples() -> None:
    app = open_app()
    assert any("p = a − b = 59 et q = a + b = 101" in s.value for s in app.success)
    app = open_app(method="Wiener")
    assert any("d = 5, puis p = 239 et q = 379" in s.value for s in app.success)


def test_attack_then_shor_then_rerun() -> None:
    """The sequence render, attack, Shor, rerun used to crash the server inside
    Qiskit's compiled core. The results must also survive the reruns."""
    app = open_app()
    app.run()  # a plain rerun, as when the user moves a widget
    app.button(key="attack").click().run()
    app.button(key="shor").click().run()
    app.run()
    assert not app.exception
    assert app.metric[0].value == "bonjour"
    assert any("15 = 3 × 5" in s.value for s in app.success)


@pytest.mark.parametrize("n", [21, 33, 35])
def test_shor_factors_the_other_numbers(n: int) -> None:
    app = open_app(shor_n=n)
    app.button(key="shor").click().run()
    assert not app.exception
    assert any(f"**{n} = " in s.value for s in app.success)
