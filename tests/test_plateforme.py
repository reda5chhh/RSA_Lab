"""Smoke tests of the interactive platform (demo/plateforme.py), run headless.

The sequence render, attack, Shor, rerun used to crash the server inside
Qiskit's compiled core; it must now run to the end without an exception.
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "demo" / "plateforme.py")
TIMEOUT = 120  # seconds per script run; the Shor run takes a few seconds


def test_weak_key_is_broken_then_shor_factors_15() -> None:
    app = AppTest.from_file(APP, default_timeout=TIMEOUT).run()
    app.sidebar.selectbox[0].set_value("p et q trop proches").run()
    app.run()  # a plain rerun, as when the user moves a widget

    app.button[0].click().run()  # "Lancer l'attaque": triage
    assert not app.exception
    assert any("Clé cassée" in s.value for s in app.success)
    assert any("sans pad" in m.value for m in app.markdown)

    app.button[1].click().run()  # "Mesurer": Shor on qubits, N = 15, a = 2
    assert not app.exception
    assert any("N = 3 × 5" in s.value for s in app.success)

    app.run()
    assert not app.exception
