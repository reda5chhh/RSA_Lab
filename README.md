# rsa-lab

Laboratoire pédagogique de cryptanalyse de RSA : **factorisation et clés
faibles**. Sept attaques écrites à la main, mesurées sur des campagnes
reproductibles, plus un outil de triage pour une clé dont la faiblesse n'est pas
annoncée.

> Toutes les clés attaquées sont générées par le laboratoire lui-même, avec des
> paramètres volontairement affaiblis et des germes aléatoires fixés. Ce code
> est pédagogique ; il ne vise aucun système réel et le RSA implémenté ici (sans
> bourrage, PRNG ensemencé) ne doit jamais servir en production.

## Installation

```bash
make install            # crée .venv et installe requirements.txt
```

Sans `make` (Windows) :

```powershell
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

Python 3.11 ou plus récent. `gmpy2` et `pycryptodome` ne servent qu'aux
vérifications croisées des tests ; `matplotlib` aux figures ; `qiskit`,
`qiskit-aer` et `pylatexenc` à la simulation de l'algorithme de Shor par qubits
(`rsalab/attacks/shor_qiskit.py`) et au tracé de son circuit ; `streamlit` à la
plateforme interactive.

Dans toute la suite, `PY` désigne `.venv/Scripts/python` sous Windows et
`.venv/bin/python` ailleurs.

## Tests

```bash
make test               # ou : $PY -m pytest
```

143 tests, environ 2 minutes. Chaque attaque est testée contre une clé portant
exactement la faiblesse visée **et** contre des clés qui doivent lui résister.

## Reproduire les figures

Toutes d'un coup :

```bash
make experiments
```

Une par une (chaque commande écrit son CSV dans `data/results/` et son PNG dans
`report/figures/`) :

| Commande | Figure | Durée |
|---|---|---|
| `$PY -m experiments.exp_trial_vs_size` | `trial_vs_size.png` | ~1 min 40 |
| `$PY -m experiments.exp_fermat_vs_gap` | `fermat_vs_gap.png` | ~30 s |
| `$PY -m experiments.exp_gcd_scaling` | `gcd_scaling.png` | ~25 s |
| `$PY -m experiments.exp_scenario_matrix` | `scenario_matrix.png` | ~1 min 20 |
| `$PY -m experiments.exp_shor` | `shor.png` | ~10 s |
| `$PY -m experiments.exp_shor_qiskit` | `shor_qiskit.png`, `shor_qiskit_circuit.png` | ~10 s |

## Attaquer une clé

```bash
make challenge DATA=data/sample_challenge.json
# ou : $PY -m rsalab.cli challenge --data FICHIER [--timeout SECONDES]
```

Le jeu d'essai livré contient huit clés (une saine, sept faiblesses
différentes) ; sept tombent, chacune par l'attaque attendue. Pour le
régénérer :

```bash
$PY -m rsalab.cli sample --out data/sample_challenge.json
```

### Format d'entrée

JSON (un objet, une liste d'objets, ou `{"moduli": [...], "challenges": [...]}`)
ou CSV avec une clé par ligne. Champs reconnus :

| Champ | Synonymes acceptés | Obligatoire |
|---|---|---|
| `n` | `modulus` | oui |
| `e` | `exponent`, `public_exponent` | oui |
| `c` | `ciphertext`, `cipher` | non |
| `others` | `other_moduli`, `moduli`, `batch` | non |
| `name` | `id`, `label` | non |

Les entiers sont acceptés en décimal ou en hexadécimal préfixé `0x`. Quand un
fichier contient plusieurs clés, chacune voit les autres comme modules frères,
ce qui active la recherche de facteur partagé.

```json
{
  "moduli": ["123...", "456..."],
  "challenges": [{"name": "defi", "n": "789...", "e": "65537", "c": "321..."}]
}
```

## Rapport et soutenance

```bash
make report             # latexmk -pdf dans report/ -> report/main.pdf
```

- `report/main.tex` + `report/sections/` : le rapport en français (les figures
  sont lues depuis `report/figures/`, il faut donc avoir lancé
  `make experiments` au moins une fois).
- `report/recommendations.md` : les recommandations détaillées, chiffres à
  l'appui.
- `slides/outline.md` : plan de 10 à 12 diapositives.
- `bash demo/demo.sh` : démonstration de deux minutes (Fermat, GCD par lots,
  triage).

## Plateforme interactive

```bash
make platform           # ou : $PY -m streamlit run demo/plateforme.py --server.address localhost
```

Ouvre `http://localhost:8501` dans le navigateur. Outil de présentation
construit au-dessus de `rsalab`, sans le modifier :

- **Casser une clé** : choisir un défaut, écrire un message, cliquer sur
  « Casser la clé ». La page affiche le message retrouvé, pourquoi l'attaque
  marche et comment l'éviter. Par défaut, seule l'attaque adaptée au défaut est
  lancée ; on peut aussi les essayer toutes, avec un chronomètre en direct.
  « Aucun défaut » sert de témoin : toutes les attaques échouent.
- **Comprendre** : Fermat et Wiener pas à pas, sur de petits nombres
  vérifiables à la main, puis sur la clé du premier onglet.
- **Ordinateur quantique** : choisir N, regarder l'histogramme des mesures se
  remplir, puis lire la période et les facteurs. Le circuit Qiskit est repliable.

Les réglages (taille de la clé, temps maximal, numéro de la clé, base a) et les
grands nombres sont repliés : rien n'est à régler pour une démonstration.

Le serveur n'écoute que sur `localhost` (`.streamlit/config.toml`). Toutes les
opérations Qiskit passent par un seul fil d'exécution : le cœur compilé de
Qiskit faisait planter le serveur quand deux exécutions successives du script
l'utilisaient.

## Structure

```
rsalab/        core, recover, triage, cli, samples + attacks/
experiments/   une campagne par figure
tests/         143 tests pytest
data/results/  mesures brutes (CSV)
report/        rapport LaTeX, figures, recommandations
slides/, demo/ soutenance
```

Les règles du projet (style, docstrings mathématiques, reproductibilité) sont
dans `CLAUDE.md`.
