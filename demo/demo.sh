#!/usr/bin/env bash
# Démonstration de 2 minutes : trois attaques, trois faiblesses.
# Usage : bash demo/demo.sh     (depuis la racine du dépôt)
set -euo pipefail
export PYTHONIOENCODING=utf-8  # les sorties sont en français

PY="${PY:-.venv/Scripts/python}"
[ -x "$PY" ] || PY=".venv/bin/python"
[ -x "$PY" ] || PY="python3"

say() { printf '\n\033[1;34m== %s\033[0m\n' "$1"; }
pause() { sleep "${DEMO_PAUSE:-2}"; }

say "rsa-lab : casser des clés RSA mal générées"
echo "Toutes les clés sont générées ici même, avec une faiblesse plantée."
pause

say "1/3  Fermat : p et q trop proches"
echo "La clé a un écart |p-q| d'environ 2^32. Fermat part de a = ceil(sqrt(n))"
echo "et cherche a^2 - n carré parfait : ici, une seule itération suffit."
pause
"$PY" - <<'PYEOF'
from rsalab.attacks.fermat import fermat
from rsalab.core import keygen
key = keygen(512, seed=2026, close_primes_gap=2**32)
print(f"n = {key.n}\n")
result = fermat(key.n)
print(f"p = {result.factors[0]}")
print(f"q = {result.factors[1]}")
print(f"-> {result.iterations} itération(s), {result.elapsed * 1000:.3f} ms")
PYEOF
pause

say "2/3  GCD par lots : un premier partagé dans un parc de 500 clés"
echo "Deux clés du lot ont été générées avec le même p (RNG défaillant)."
echo "Un seul pgcd suffit à casser les deux ; l'arbre des produits les trouve"
echo "sans tester les 124 750 paires."
pause
"$PY" - <<'PYEOF'
from time import perf_counter

from rsalab.attacks.gcd import batch_gcd
from rsalab.core import generate_batch

keys, truth = generate_batch(500, 256, shared_primes=1, seed=7)
start = perf_counter()
found = batch_gcd([k.n for k in keys])
elapsed = perf_counter() - start
print(f"500 clés analysées en {elapsed * 1000:.1f} ms")
print(f"paires plantées   : {truth}")
print(f"paires détectées  : {sorted({tuple(sorted((f.index, j))) for f in found for j in f.partners})}")
print(f"premier partagé   : {found[0].p}")
PYEOF
pause

say "3/3  Triage : une clé dont la faiblesse n'est pas annoncée"
echo "Le triage enchaîne les attaques de la moins chère à la plus chère."
echo "Fichier d'entrée : data/sample_challenge.json (8 clés, 7 faiblesses)."
pause
"$PY" -m rsalab.cli challenge --data data/sample_challenge.json --timeout 3 \
  | grep -E "^Cible|REUSSITE|Aucune attaque|clés cassées"

say "Bilan"
echo "7 clés sur 8 cassées, chacune par l'attaque qui vise sa faiblesse."
echo "La clé correctement générée résiste aux sept attaques."
