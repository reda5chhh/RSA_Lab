"""Plateforme interactive : générer une clé faible, l'attaquer et voir ce qui se passe.

Outil de présentation construit au-dessus de rsalab, sans rien y changer.
Lancement : make platform  (ou : python -m streamlit run demo/plateforme.py)

Trois onglets :
  1. Attaquer une clé : on choisit une faiblesse, une taille et une attaque (ou le
     triage complet) ; le temps écoulé s'affiche en direct, puis la clé privée
     reconstruite et le message déchiffré.
  2. Pas à pas : les étapes internes de Fermat et de Wiener sur la même clé.
  3. Shor sur qubits : le circuit Qiskit, l'histogramme des mesures qui se
     remplit, puis la fraction continue qui donne la période et les facteurs.
"""

import io
import math
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # import rsalab

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from rsalab.attacks import AttackResult
from rsalab.attacks.shor import order_from_measurement
from rsalab.attacks.shor_qiskit import order_finding_circuit, sample_measurements
from rsalab.attacks.wiener import continued_fraction, convergents
from rsalab.core import (
    decrypt,
    encrypt,
    int_to_text,
    keygen,
    keygen_small_d,
    keygen_smooth,
    random_prime,
    safe_prime,
    text_to_int,
)
from rsalab.recover import recover
from rsalab.samples import FERMAT_GAP, SMALL_FACTOR_BITS, SMOOTH_BOUND, TINY_FACTOR_BITS
from rsalab.triage import Challenge, attacks

KEY_SIZES = (128, 256, 512)
SMALL_E = 3  # exposant public minuscule de la faiblesse « petit e sans padding »
REFRESH_SECONDS = 0.1  # rafraîchissement du chronomètre pendant une attaque
STEP_ROWS = 12  # lignes affichées dans les tableaux pas à pas
SHOR_MODULI = (15, 21, 33, 35)  # 12 à 18 qubits : simulables en quelques secondes
SHOR_BATCHES = 10  # l'histogramme est rempli en 10 lots, pour le voir se construire
TRIAGE = "Triage : toutes les attaques, de la moins chère à la plus chère"

WEAKNESSES = {
    "Clé saine": "Aucune faiblesse : toutes les attaques doivent échouer.",
    "p et q trop proches": f"|p − q| ≈ 2^{FERMAT_GAP.bit_length() - 1} : Fermat la casse en une itération.",
    "Facteur minuscule": f"p n'a que {TINY_FACTOR_BITS} bits : la division d'essai le trouve.",
    "Petit facteur": f"p a {SMALL_FACTOR_BITS} bits (premier sûr) : Pollard ρ le trouve.",
    "p − 1 friable": f"p − 1 n'a que des facteurs ≤ {SMOOTH_BOUND} : Pollard p − 1.",
    "Petit exposant privé d": "d < n^(1/4)/3 : la fraction continue de e/n le révèle (Wiener).",
    "Petit e sans padding": f"e = {SMALL_E} et m^e < n : la racine e-ième de c donne m.",
    "Premier partagé": "p est réutilisé dans une autre clé : un PGCD suffit.",
}
# rsalab parle anglais ; la plateforme traduit l'affichage (inconnu : laissé tel quel).
FRENCH = {
    "trial division": "Division d'essai",
    "shared factor (batch GCD)": "Facteur partagé (PGCD par lots)",
    "small e without padding": "Petit e sans padding",
    "a small prime factor": "un petit facteur premier",
    "p and q close together": "p et q proches",
    "a prime shared with another key": "un premier partagé avec une autre clé",
    "p-1 with only small prime factors": "p − 1 n'a que de petits facteurs premiers",
    "a factor within reach of sqrt(p) steps": "un facteur à portée de √p pas",
    "a private exponent d below n^(1/4)/3": "un exposant privé d < n^(1/4)/3",
    "m^e smaller than n, so c has an exact e-th root": "m^e < n : c a une racine e-ième exacte",
    "factor found": "facteur trouvé",
    "e-th root is exact": "la racine e-ième est exacte",
    "n is prime": "n est premier",
    "timeout": "temps écoulé",
    "iteration limit reached": "limite d'itérations atteinte",
    "no convergent gives a factorisation: d is not small": "aucune réduite ne factorise : d n'est pas petit",
    "no prime shared with the other moduli": "aucun premier partagé avec les autres modules",
    "c is not a perfect e-th power: the message wrapped around n": "c n'est pas une puissance e-ième : m^e a dépassé n",
    "a^M = 1 mod n: both factors absorbed, lower B1": "a^M = 1 mod n : les deux facteurs absorbés, baisser B1",
}


@st.cache_data
def make_challenge(weakness: str, bits: int, seed: int, message: str) -> Challenge:
    """Le défi public (n, e, c) d'une clé où la faiblesse choisie est plantée."""
    rng = random.Random(seed)
    others: tuple[int, ...] = ()
    if weakness == "p et q trop proches":
        key = keygen(bits, seed=seed, close_primes_gap=FERMAT_GAP)
    elif weakness == "Facteur minuscule":
        key = keygen(bits, seed=seed, shared_prime=random_prime(TINY_FACTOR_BITS, rng))
    elif weakness == "Petit facteur":
        key = keygen(bits, seed=seed, shared_prime=safe_prime(SMALL_FACTOR_BITS, rng))
    elif weakness == "p − 1 friable":
        key = keygen_smooth(bits, SMOOTH_BOUND, seed=seed)
    elif weakness == "Petit exposant privé d":
        key = keygen_small_d(bits, seed=seed)
    elif weakness == "Premier partagé":
        sibling = keygen(bits, seed=seed + 1)
        key = keygen(bits, seed=seed, shared_prime=sibling.p)
        others = (sibling.n,)
    elif weakness == "Petit e sans padding":
        key = keygen(bits, e=SMALL_E, seed=seed)
    else:
        key = keygen(bits, seed=seed)
    c = encrypt(text_to_int(message), key.public)
    return Challenge(key.n, key.e, c, others, weakness)


@st.cache_resource
def qiskit_thread() -> ThreadPoolExecutor:
    """The one thread that runs Qiskit. Qiskit's compiled core crashed the server
    when two successive Streamlit script threads both used it, so every Qiskit
    call goes through this thread, and only plain data comes back."""
    return ThreadPoolExecutor(max_workers=1)


def circuit_png(a: int, n: int) -> bytes:
    """The order-finding circuit drawn as a PNG (run in the Qiskit thread)."""
    figure = order_finding_circuit(a, n).draw("mpl", fold=-1, style={"name": "bw"})
    buffer = io.BytesIO()
    figure.savefig(buffer, format="png", bbox_inches="tight")
    plt.close(figure)
    return buffer.getvalue()


def run_live(run, label: str) -> AttackResult:
    """Lance l'attaque dans un fil séparé et affiche le chronomètre en direct."""
    clock = st.empty()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run)
        start = time.perf_counter()
        while not future.done():
            clock.markdown(f"⏳ **{label}** … {time.perf_counter() - start:.1f} s")
            time.sleep(REFRESH_SECONDS)
        clock.empty()
        return future.result()


def show_attempt(name: str, note: str, result: AttackResult) -> None:
    icon = "✅" if result.success else "❌"
    st.markdown(
        f"{icon} **{FRENCH.get(name, name)}** — vise : {FRENCH.get(note, note)}  \n"
        f"`{result.iterations:,}` itérations, `{result.elapsed * 1000:.1f}` ms — "
        f"{FRENCH.get(result.reason, result.reason)}"
    )


def show_break(challenge: Challenge, result: AttackResult) -> None:
    """Clé privée reconstruite et message déchiffré, ou message obtenu sans factoriser."""
    if result.factors:
        key = recover(challenge.n, challenge.e, result.factors[0])
        st.success("Clé cassée : clé privée reconstruite et vérifiée.")
        st.code(f"p = {key.p}\nq = {key.q}\nd = {key.d}", language=None)
        plaintext = decrypt(challenge.c, key)
    else:
        st.success("Message retrouvé sans factoriser n.")
        plaintext = result.message
    st.markdown(f"Message déchiffré : **{int_to_text(plaintext)}**")


def tab_attack(challenge: Challenge, timeout: float) -> None:
    pipeline = attacks(challenge, timeout)
    names = [TRIAGE, *(name for name, _, _ in pipeline)]
    choice = st.selectbox("Attaque", names, format_func=lambda name: FRENCH.get(name, name))
    if not st.button("Lancer l'attaque", type="primary"):
        return
    selected = pipeline if choice == TRIAGE else [p for p in pipeline if p[0] == choice]
    for name, note, run in selected:
        result = run_live(run, FRENCH.get(name, name))
        show_attempt(name, note, result)
        if result.success:
            show_break(challenge, result)
            return
    st.error("Aucune attaque n'a réussi : la clé résiste.")


def tab_steps(challenge: Challenge) -> None:
    st.markdown(
        "**Fermat** cherche a ≥ √n tel que a² − n soit un carré b² ; "
        "alors n = (a − b)(a + b)."
    )
    a = math.isqrt(challenge.n)
    a += a * a < challenge.n
    rows = []
    for step in range(1, STEP_ROWS + 1):
        b_squared = a * a - challenge.n
        b = math.isqrt(b_squared)
        square = b * b == b_squared
        rows.append({"itération": step, "a − ⌈√n⌉": step - 1, "a² − n carré ?": "oui" if square else "non"})
        if square:
            break
        a += 1
    st.dataframe(pd.DataFrame(rows), hide_index=True)
    st.caption("Si aucune ligne ne dit « oui », p et q sont trop éloignés : Fermat est sans espoir.")

    st.markdown(
        "**Wiener** teste les réduites k/d de la fraction continue de e/n : si d est "
        "petit, l'une d'elles donne φ(n) = (e·d − 1)/k, donc p et q."
    )
    rows = []
    for index, (k, d) in enumerate(convergents(continued_fraction(challenge.e, challenge.n))):
        if index >= STEP_ROWS:
            break
        valid = k > 0 and (challenge.e * d - 1) % k == 0
        rows.append({"réduite": index, "k": str(k), "d candidat": str(d), "(e·d − 1)/k entier ?": "oui" if valid else "non"})
    st.dataframe(pd.DataFrame(rows), hide_index=True)


def tab_shor() -> None:
    st.markdown(
        "Le circuit de `rsalab/attacks/shor_qiskit.py` est simulé porte par porte "
        "par Qiskit Aer : 2L qubits de comptage, L qubits de travail."
    )
    left, right = st.columns(2)
    n = left.selectbox("N", SHOR_MODULI)
    bases = [a for a in range(2, n) if math.gcd(a, n) == 1]
    a = right.selectbox("a (premier avec N)", bases)
    shots = st.slider("Nombre de mesures", 100, 2000, 1000, step=100)
    width = n.bit_length()
    q = 1 << (2 * width)
    st.markdown(f"**{3 * width} qubits**, Q = 2^{2 * width} = {q}.")
    with st.expander("Voir le circuit"):
        st.image(qiskit_thread().submit(circuit_png, a, n).result())
    if not st.button("Mesurer", type="primary"):
        return

    counts: dict[int, int] = {}
    chart = st.empty()
    for batch in range(SHOR_BATCHES):
        batch_counts = qiskit_thread().submit(sample_measurements, a, n, shots // SHOR_BATCHES, batch)
        for y, count in batch_counts.result().items():
            counts[y] = counts.get(y, 0) + count
        frame = pd.DataFrame({"y": list(counts), "occurrences": list(counts.values())})
        chart.bar_chart(frame, x="y", y="occurrences")

    r_true = next(r for r in range(1, n) if pow(a, r, n) == 1)
    rows = []
    for y in sorted(counts, key=counts.get, reverse=True):
        r = order_from_measurement(y, q, a, n)
        rows.append({"y": y, "occurrences": counts[y], "y/Q": f"{y}/{q}", "r trouvé": str(r) if r else "—"})
    st.dataframe(pd.DataFrame(rows), hide_index=True)

    found = [row["r trouvé"] for row in rows if row["r trouvé"] != "—"]
    if not found:
        st.warning("Aucune mesure n'a révélé la période : relancer.")
        return
    r = int(found[0])
    st.markdown(f"Période trouvée : **r = {r}** (vérification par force brute : {r_true}).")
    if r % 2:
        st.warning(f"r = {r} est impair : choisir une autre valeur de a.")
        return
    half = pow(a, r // 2, n)
    if half == n - 1:
        st.warning(f"a^(r/2) ≡ −1 (mod {n}) : choisir une autre valeur de a.")
        return
    p = math.gcd(half - 1, n)
    st.success(f"b = a^(r/2) mod N = {half} ; pgcd(b − 1, N) = {p} ; N = {p} × {n // p}")


def main() -> None:
    st.set_page_config(page_title="rsa-lab", page_icon="🔓", layout="wide")
    st.title("rsa-lab : casser des clés RSA mal générées")
    with st.sidebar:
        st.header("La clé")
        weakness = st.selectbox("Faiblesse plantée", list(WEAKNESSES))
        st.caption(WEAKNESSES[weakness])
        bits = st.select_slider("Taille de n (bits)", KEY_SIZES, value=256)
        seed = st.number_input("Graine", value=2026, step=1)
        message = st.text_input("Message à chiffrer", "sans pad", max_chars=8)
        timeout = st.slider("Temps maximal par attaque (s)", 1, 30, 5)
    if not message:
        st.warning("Écrire un message à chiffrer.")
        return
    challenge = make_challenge(weakness, bits, int(seed), message)
    if challenge.e == SMALL_E and text_to_int(message) ** SMALL_E >= challenge.n:
        st.warning(f"Ici m^{SMALL_E} ≥ n : raccourcir le message ou agrandir la clé, sinon l'attaque échoue.")
    st.code(f"n = {challenge.n}\ne = {challenge.e}\nc = {challenge.c}", language=None)

    attack, steps, shor = st.tabs(["Attaquer la clé", "Pas à pas", "Shor sur qubits"])
    with attack:
        tab_attack(challenge, timeout)
    with steps:
        tab_steps(challenge)
    with shor:
        tab_shor()


main()
