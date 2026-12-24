"""Plateforme interactive : choisir une clé RSA mal fabriquée et la casser.

Outil de présentation construit au-dessus de rsalab, sans rien y changer.
Lancement : make platform  (ou : python -m streamlit run demo/plateforme.py)

Trois onglets, du plus simple au plus avancé :
  1. Casser une clé : choisir un défaut, écrire un message, lancer l'attaque. La
     page dit en clair ce qui a été trouvé et pourquoi ; les grands nombres et les
     réglages sont repliés.
  2. Comprendre : Fermat et Wiener pas à pas, sur des nombres à taille humaine.
  3. Ordinateur quantique : l'algorithme de Shor sur le circuit Qiskit simulé.
"""

import io
import math
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # import rsalab

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from rsalab.attacks import AttackResult
from rsalab.attacks.shor import order_from_measurement
from rsalab.attacks.shor_qiskit import order_finding_circuit, sample_measurements
from rsalab.attacks.wiener import continued_fraction, convergents, wiener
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
SMALL_E = 3  # exposant public minuscule du défaut « message sans protection »
REFRESH_SECONDS = 0.1  # rafraîchissement du chronomètre pendant une attaque
FERMAT_ROWS = 12  # essais affichés pour Fermat, qui peut en demander des milliards
SHOWN_DIGITS = 12  # chiffres gardés à chaque bout d'un grand nombre abrégé
FERMAT_EXAMPLE = 5959  # 59 × 101, l'exemple du rapport : trois essais
WIENER_EXAMPLE = (90581, 17993)  # (n, e) de l'exemple du rapport : d = 5
# N -> base a proposée (ordre pair, a^(r/2) ≠ −1). 12 à 18 qubits : quelques secondes.
SHOR_BASES = {15: 7, 21: 2, 33: 5, 35: 2}
SHOR_BATCHES = 10  # l'histogramme est rempli en 10 lots, pour le voir se construire


class Weakness(NamedTuple):
    """Un défaut de clé, expliqué sans jargon."""

    attack: str | None  # nom, dans rsalab.triage, de l'attaque qui le vise
    summary: str  # ce qui ne va pas dans la clé
    why: str  # pourquoi l'attaque a marché
    advice: str  # comment l'éviter


HEALTHY = "Aucun défaut"
WEAKNESSES = {
    "p et q trop proches": Weakness(
        "Fermat",
        "Les deux nombres premiers secrets p et q sont presque égaux.",
        "Si p et q sont voisins, ils sont tous les deux tout près de √n. "
        "L'attaque de Fermat cherche à partir de là et tombe dessus tout de suite.",
        "Tirer p et q au hasard, indépendamment l'un de l'autre.",
    ),
    "p minuscule": Weakness(
        "trial division",
        f"Le nombre premier secret p est très petit ({TINY_FACTOR_BITS} bits).",
        "Il suffit d'essayer les diviseurs un par un : 2, 3, 5, 7… "
        "Un ordinateur en teste des millions par seconde.",
        "Choisir p et q de même taille, 1024 bits chacun au minimum.",
    ),
    "p assez petit": Weakness(
        "Pollard rho",
        f"p a {SMALL_FACTOR_BITS} bits : trop grand pour tout essayer, trop petit pour être sûr.",
        "Pollard ρ fait une marche au hasard qui finit par boucler. "
        "La boucle révèle p après environ √p pas seulement.",
        "Choisir p et q de même taille, 1024 bits chacun au minimum.",
    ),
    "p − 1 trop simple": Weakness(
        "Pollard p-1",
        f"p − 1 est un produit de petits nombres (tous sous {SMOOTH_BOUND}).",
        "Quand p − 1 se découpe en petits morceaux, un calcul de puissances "
        "bien choisi fait apparaître p.",
        "Tirer p au hasard : un grand premier aléatoire n'a presque jamais ce défaut.",
    ),
    "Clé privée trop petite": Weakness(
        "Wiener",
        "L'exposant privé d a été choisi petit pour déchiffrer plus vite.",
        "Si d est petit, la fraction e/n en donne une très bonne approximation. "
        "L'attaque de Wiener lit d dans cette fraction.",
        "Fixer e = 65537 et laisser d en découler : il sera grand.",
    ),
    "Message sans protection": Weakness(
        "small e without padding",
        f"e = {SMALL_E} et le message est chiffré tel quel, sans bourrage.",
        f"Le message au cube reste plus petit que n : le chiffré est simplement m³. "
        "Une racine cubique rend le message, sans même casser la clé.",
        "Toujours ajouter un bourrage aléatoire (OAEP) avant de chiffrer.",
    ),
    "Premier déjà utilisé": Weakness(
        "shared factor (batch GCD)",
        "Le même p a servi à fabriquer une autre clé publique.",
        "Les deux clés ont p en commun : leur plus grand diviseur commun est p. "
        "Le calcul est immédiat, quelle que soit la taille des clés.",
        "Utiliser un vrai générateur aléatoire, bien initialisé.",
    ),
    HEALTHY: Weakness(
        None,
        "Une clé bien fabriquée : aucune attaque ne doit réussir.",
        "",
        "",
    ),
}
# rsalab parle anglais ; la plateforme traduit l'affichage (inconnu : laissé tel quel).
FRENCH = {
    "trial division": "Division d'essai",
    "shared factor (batch GCD)": "Premier partagé (PGCD)",
    "Pollard p-1": "Pollard p − 1",
    "Pollard rho": "Pollard ρ",
    "small e without padding": "Racine e-ième",
    "a small prime factor": "un facteur p minuscule",
    "p and q close together": "p et q trop proches",
    "a prime shared with another key": "un premier déjà utilisé",
    "p-1 with only small prime factors": "p − 1 trop simple",
    "a factor within reach of sqrt(p) steps": "un facteur p assez petit",
    "a private exponent d below n^(1/4)/3": "une clé privée d trop petite",
    "m^e smaller than n, so c has an exact e-th root": "un message sans protection",
}

ONE_ATTACK = "L'attaque adaptée à ce défaut"
ALL_ATTACKS = "Toutes les attaques, l'une après l'autre"


# --- Affichage des nombres ----------------------------------------------------


def short(number: int) -> str:
    """Un grand nombre abrégé : début, fin et nombre de chiffres."""
    digits = str(number)
    if len(digits) <= 2 * SHOWN_DIGITS:
        return digits
    return f"{digits[:SHOWN_DIGITS]}…{digits[-SHOWN_DIGITS:]} ({len(digits)} chiffres)"


def duration(seconds: float) -> str:
    if seconds < 0.001:
        return "moins de 1 ms"
    text = f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.1f} s"
    return text.replace(".", ",")


# --- Onglet 1 : casser une clé ------------------------------------------------


@st.cache_data
def make_challenge(weakness: str, bits: int, seed: int, message: str) -> Challenge | None:
    """Le défi public (n, e, c), ou None si le message est trop long pour la clé."""
    rng = random.Random(seed)
    others: tuple[int, ...] = ()
    if weakness == "p et q trop proches":
        key = keygen(bits, seed=seed, close_primes_gap=FERMAT_GAP)
    elif weakness == "p minuscule":
        key = keygen(bits, seed=seed, shared_prime=random_prime(TINY_FACTOR_BITS, rng))
    elif weakness == "p assez petit":
        key = keygen(bits, seed=seed, shared_prime=safe_prime(SMALL_FACTOR_BITS, rng))
    elif weakness == "p − 1 trop simple":
        key = keygen_smooth(bits, SMOOTH_BOUND, seed=seed)
    elif weakness == "Clé privée trop petite":
        key = keygen_small_d(bits, seed=seed)
    elif weakness == "Premier déjà utilisé":
        sibling = keygen(bits, seed=seed + 1)
        key = keygen(bits, seed=seed, shared_prime=sibling.p)
        others = (sibling.n,)
    elif weakness == "Message sans protection":
        key = keygen(bits, e=SMALL_E, seed=seed)
    else:
        key = keygen(bits, seed=seed)
    m = text_to_int(message)
    # Ce défaut n'existe que si m^e < n ; sinon il faut seulement m < n.
    if (m**SMALL_E if weakness == "Message sans protection" else m) >= key.n:
        return None
    return Challenge(key.n, key.e, encrypt(m, key.public), others, weakness)


def run_live(run, label: str, timeout: float) -> AttackResult:
    """Lance l'attaque dans un fil séparé et affiche le chronomètre en direct."""
    clock = st.empty()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run)
        start = time.perf_counter()
        while not future.done():
            elapsed = time.perf_counter() - start
            clock.progress(min(elapsed / timeout, 1.0), f"{label} : {elapsed:.0f} s sur {timeout} s au maximum")
            time.sleep(REFRESH_SECONDS)
        clock.empty()
        return future.result()


def run_attacks(challenge: Challenge, only: str | None, timeout: int) -> list[tuple[str, str, AttackResult]]:
    """Les attaques essayées, jusqu'à la première réussite. only=None : toutes."""
    pipeline = [p for p in attacks(challenge, timeout) if only in (None, p[0])]
    tried = []
    for index, (name, note, run) in enumerate(pipeline, 1):
        label = f"Attaque {index} sur {len(pipeline)}, {FRENCH.get(name, name)}"
        result = run_live(run, label, timeout)
        tried.append((name, note, result))
        if result.success:
            break
    return tried


def show_result(challenge: Challenge, tried: list[tuple[str, str, AttackResult]]) -> None:
    """Le verdict en clair d'abord ; les nombres et le détail sont repliés."""
    name, _, result = tried[-1]
    if not result.success:
        st.info(
            "**La clé a résisté.** Aucune attaque n'a réussi dans le temps donné. "
            + ("C'est normal : cette clé est bien fabriquée." if challenge.name == HEALTHY
               else "Augmentez le temps maximal dans les réglages, puis relancez.")
        )
    else:
        key = recover(challenge.n, challenge.e, result.factors[0]) if result.factors else None
        plaintext = decrypt(challenge.c, key) if key else result.message
        broken = "Clé cassée" if key else "Message retrouvé sans casser la clé"
        st.success(f"**{broken}** avec l'attaque {FRENCH.get(name, name)}, en {duration(result.elapsed)}.")
        st.metric("Message secret retrouvé", int_to_text(plaintext))
        weakness = WEAKNESSES[challenge.name]
        st.markdown(f"**Pourquoi ça marche.** {weakness.why}")
        st.markdown(f"**Comment l'éviter.** {weakness.advice}")
        if key:
            with st.expander("Voir la clé privée retrouvée"):
                st.code(f"p = {key.p}\nq = {key.q}\nd = {key.d}", language=None, wrap_lines=True)
    if len(tried) > 1:
        st.markdown("**Attaques essayées**")
        st.table(
            pd.DataFrame(
                {
                    "Attaque": [FRENCH.get(n, n) for n, _, _ in tried],
                    "Cherche": [FRENCH.get(note, note) for _, note, _ in tried],
                    "Résultat": ["réussie" if r.success else "échec" for _, _, r in tried],
                    "Temps": [duration(r.elapsed) for _, _, r in tried],
                }
            ).set_index("Attaque")
        )


def tab_attack() -> Challenge | None:
    st.subheader("1. Choisissez le défaut de la clé")
    weakness = st.pills(
        "Défaut de la clé", list(WEAKNESSES), default=next(iter(WEAKNESSES)),
        required=True, label_visibility="collapsed", key="weakness",
    )
    st.markdown(WEAKNESSES[weakness].summary)

    st.subheader("2. Écrivez un message secret")
    message = st.text_input(
        "Message secret", "bonjour", max_chars=20, label_visibility="collapsed", key="message"
    )
    with st.expander("Réglages (facultatif)"):
        bits = st.select_slider("Taille de la clé, en bits", KEY_SIZES, value=256)
        timeout = st.slider("Temps maximal par attaque, en secondes", 1, 30, 5)
        seed = st.number_input(
            "Numéro de la clé", value=2026, step=1,
            help="Changer ce numéro fabrique une autre clé ; le même numéro redonne la même clé.",
        )
    if not message:
        st.warning("Écrivez un message pour continuer.")
        return None
    challenge = make_challenge(weakness, bits, int(seed), message)
    if challenge is None:
        st.warning("Ce message est trop long pour cette clé. Raccourcissez-le, ou agrandissez la clé dans les réglages.")
        return None
    with st.expander("Voir ce que l'attaquant connaît (clé publique et message chiffré)"):
        st.code(
            f"n = {challenge.n}\ne = {challenge.e}\nmessage chiffré c = {challenge.c}",
            language=None, wrap_lines=True,
        )

    st.subheader("3. Cassez la clé")
    target = WEAKNESSES[weakness].attack
    mode = ALL_ATTACKS
    if target:
        mode = st.radio(
            "Attaque à lancer", [ONE_ATTACK, ALL_ATTACKS], label_visibility="collapsed", key="mode",
            captions=[
                f"{FRENCH.get(target, target)} : le plus rapide.",
                "Comme devant une clé inconnue. Plus long : chaque échec peut prendre tout le temps donné.",
            ],
        )
    else:
        st.markdown("Toutes les attaques vont être essayées, l'une après l'autre.")
    # Le résultat est gardé tant que la clé et le mode ne changent pas : toucher un
    # autre onglet ne l'efface pas.
    run_id = (challenge, mode, timeout)
    if st.button("Casser la clé", type="primary", key="attack"):
        only = target if mode == ONE_ATTACK else None
        st.session_state.attack_run = (run_id, run_attacks(challenge, only, timeout))
    saved_id, tried = st.session_state.get("attack_run", (None, []))
    if saved_id == run_id:
        show_result(challenge, tried)
    return challenge


# --- Onglet 2 : comprendre ----------------------------------------------------


def show_fermat(n: int) -> None:
    """Les premiers essais de Fermat sur n, puis la conclusion."""
    a = math.isqrt(n)
    a += a * a < n
    rows, found = [], None
    while len(rows) < FERMAT_ROWS and found is None:
        rest = a * a - n
        b = math.isqrt(rest)
        found = (a, b) if b * b == rest else None
        rows.append({"a": short(a), "a² − n": short(rest), "Est-ce un carré ?": f"oui : {short(b)}²" if found else "non"})
        a += 1
    st.table(pd.DataFrame(rows).set_index("a"))
    if found:
        a, b = found
        st.success(f"Trouvé : p = a − b = {short(a - b)} et q = a + b = {short(a + b)}.")
    else:
        st.info(f"Rien après {FERMAT_ROWS} essais : p et q sont trop éloignés pour cette attaque.")


def show_wiener(n: int, e: int) -> None:
    """Les fractions k/d essayées par Wiener sur (n, e), puis la conclusion."""
    result = wiener(n, e)
    tried = list(convergents(continued_fraction(e, n)))[: result.iterations]
    rows = [
        {"Essai": i, "Fraction k/d": f"{short(k)} / {short(d)}",
         "Donne p et q ?": "oui" if result.success and i == len(tried) else "non"}
        for i, (k, d) in enumerate(tried, 1)
    ]
    st.dataframe(pd.DataFrame(rows), hide_index=True)
    if result.success:
        p, q = result.factors
        st.success(f"Trouvé : d = {short(tried[-1][1])}, puis p = {short(p)} et q = {short(q)}.")
    else:
        st.info("Aucune fraction ne convient : d est trop grand pour cette attaque.")


def tab_understand(challenge: Challenge | None) -> None:
    st.markdown("Deux attaques, étape par étape, sur des nombres assez petits pour être vérifiés à la main.")
    method = st.segmented_control(
        "Attaque à expliquer", ["Fermat", "Wiener"], default="Fermat", required=True, key="method"
    )
    if method == "Fermat":
        st.markdown(
            f"**Le but :** retrouver p et q à partir de n = {FERMAT_EXAMPLE}.\n\n"
            "**L'idée :** si a² − n est un carré b², alors n = (a − b) × (a + b). "
            "On part de √n et on augmente a de 1 à chaque essai."
        )
        show_fermat(FERMAT_EXAMPLE)
    else:
        n, e = WIENER_EXAMPLE
        st.markdown(
            f"**Le but :** retrouver d à partir de n = {n} et e = {e}.\n\n"
            "**L'idée :** e/n est très proche d'une fraction simple k/d, où d est la clé privée. "
            "On essaie les meilleures fractions, de la plus simple à la plus précise."
        )
        show_wiener(n, e)
    if challenge:
        with st.expander("Même calcul sur la clé de l'onglet « Casser une clé »"):
            if method == "Fermat":
                show_fermat(challenge.n)
            else:
                show_wiener(challenge.n, challenge.e)


# --- Onglet 3 : Shor ----------------------------------------------------------


@st.cache_resource
def qiskit_thread() -> ThreadPoolExecutor:
    """The one thread that runs Qiskit. Qiskit's compiled core crashed the server
    when two successive Streamlit script threads both used it, so every Qiskit
    call goes through this thread, and only plain data comes back."""
    return ThreadPoolExecutor(max_workers=1)


def draw_circuit(a: int, n: int) -> bytes:
    """The order-finding circuit drawn as a PNG (run in the Qiskit thread)."""
    figure = order_finding_circuit(a, n).draw("mpl", fold=-1, style={"name": "bw"})
    buffer = io.BytesIO()
    figure.savefig(buffer, format="png", bbox_inches="tight")
    plt.close(figure)
    return buffer.getvalue()


@st.cache_data(show_spinner="Dessin du circuit…")
def circuit_png(a: int, n: int) -> bytes:
    return qiskit_thread().submit(draw_circuit, a, n).result()


def plot_counts(chart, counts: dict[int, int]) -> None:
    frame = pd.DataFrame({"y": list(counts), "fois": list(counts.values())})
    chart.bar_chart(frame, x="y", y="fois", x_label="Résultat mesuré", y_label="Nombre de fois")


def measure(chart, a: int, n: int, shots: int) -> dict[int, int]:
    """Mesure le circuit par lots, en remplissant l'histogramme au fur et à mesure."""
    counts: dict[int, int] = {}
    for batch in range(SHOR_BATCHES):
        future = qiskit_thread().submit(sample_measurements, a, n, shots // SHOR_BATCHES, batch)
        for y, count in future.result().items():
            counts[y] = counts.get(y, 0) + count
        plot_counts(chart, counts)
    return counts


def show_shor(a: int, n: int, counts: dict[int, int]) -> None:
    """Des mesures à la période, puis de la période aux facteurs."""
    q = 1 << (2 * n.bit_length())
    orders = {y: order_from_measurement(y, q, a, n) for y in counts}
    found = [orders[y] for y in sorted(counts, key=counts.get, reverse=True) if orders[y]]
    if not found:
        st.warning("Aucune mesure n'a révélé la période. Relancez.")
        return
    r = found[0]
    half = pow(a, r // 2, n)
    if r % 2 or half == n - 1:
        st.warning(f"La période est {r}, mais a = {a} ne permet pas de conclure. Choisissez un autre a dans les réglages.")
        return
    p = math.gcd(half - 1, n)
    st.success(f"**{n} = {p} × {n // p}**")
    st.markdown(
        f"1. Les pics du graphique donnent la période : **r = {r}**. "
        f"Les puissances de {a} modulo {n} se répètent tous les {r} pas.\n"
        f"2. On calcule {a}^({r}/2) modulo {n} = **{half}**.\n"
        f"3. Le plus grand diviseur commun de {half} − 1 et {n} est **{p}** : c'est un facteur."
    )
    with st.expander("Voir toutes les mesures"):
        st.dataframe(
            pd.DataFrame(
                [
                    {"Mesure": y, "Nombre de fois": counts[y], "Période trouvée": str(orders[y] or "aucune")}
                    for y in sorted(counts, key=counts.get, reverse=True)
                ]
            ),
            hide_index=True,
        )


def tab_shor() -> None:
    st.markdown(
        "Un ordinateur quantique casserait même une clé bien fabriquée, avec l'algorithme de Shor. "
        "Ici, il est simulé sur de tout petits nombres."
    )
    n = st.segmented_control("Nombre à factoriser", list(SHOR_BASES), default=15, required=True, key="shor_n")
    with st.expander("Réglages (facultatif)"):
        bases = [a for a in range(2, n) if math.gcd(a, n) == 1]
        a = st.selectbox(
            "Nombre de départ a", bases, index=bases.index(SHOR_BASES[n]),
            help="Certains choix de a échouent : c'est normal, l'algorithme en essaie alors un autre.",
        )
        shots = st.slider("Nombre de mesures", 100, 2000, 1000, step=100)
    with st.expander(f"Voir le circuit ({3 * n.bit_length()} qubits)"):
        st.image(circuit_png(a, n))
    clicked = st.button(f"Factoriser {n}", type="primary", key="shor")
    chart = st.empty()
    run_id = (a, n, shots)
    if clicked:
        st.session_state.shor_run = (run_id, measure(chart, a, n, shots))
    saved_id, counts = st.session_state.get("shor_run", (None, {}))
    if saved_id == run_id:
        plot_counts(chart, counts)
        show_shor(a, n, counts)


def main() -> None:
    st.set_page_config(page_title="Casser une clé RSA", page_icon="🔓")
    st.title("Casser une clé RSA")
    st.markdown(
        "Une clé RSA cache deux nombres premiers, p et q, dans leur produit n. "
        "Si elle est mal fabriquée, on peut les retrouver et lire les messages. Essayez."
    )
    attack, understand, shor = st.tabs(["Casser une clé", "Comprendre", "Ordinateur quantique"])
    with attack:
        challenge = tab_attack()
    with understand:
        tab_understand(challenge)
    with shor:
        tab_shor()


main()
