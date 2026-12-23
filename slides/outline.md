# Soutenance rsa-lab — plan de 10 à 12 diapositives

Durée visée : 12 à 15 minutes. Les trois graphiques centraux sont ceux des
diapositives 4, 6 et 8 ; tout le reste est là pour les amener et les exploiter.

---

## 1. Titre
- Cryptanalyse de RSA : factorisation et clés faibles
- Laboratoire pédagogique, clés auto-générées, rien ne vise un système réel.

## 2. La question
- Multiplier est facile, factoriser est dur — mais « dur » dépend de la
  génération de la clé.
- Question : quelles conditions exactes rendent une clé cassable, et à quel coût ?
- Annonce : 7 attaques, 4 campagnes de mesure, 1 matrice, des règles concrètes.

## 3. Factoriser, c'est casser (1 min, au tableau si possible)
- p → q = n/p → φ(n) → d = e⁻¹ mod φ(n), le tout en temps polynomial.
- Donc toute l'étude se ramène à : produire **un** facteur de n.
- Exception annoncée dès maintenant : la racine e-ième, qui contourne la clé.

## 4. **GRAPHIQUE 1 — `trial_vs_size.png`**
- Division successive : le temps double tous les 2 bits, mesure superposée à 2^(b/2).
- Message : contre l'énumération, seule la **taille** protège.
- Chute : 56 bits = une dizaine de secondes ; 2048 bits = hors de portée. Donc
  la taille est réglée. Passons à ce qui casse quand même.

## 5. Fermat : l'écart |p − q|
- n = a² − b², départ en a = ⌈√n⌉.
- Nombre d'itérations ≈ (p−q)² / (8√n) — poser la formule, elle sera vérifiée
  sur la diapositive suivante.

## 6. **GRAPHIQUE 2 — `fermat_vs_gap.png`**
- Mesure contre théorie sur 7 ordres de grandeur, accord < 1 %.
- En dessous de 2^33 d'écart : une seule itération.
- Message : la taille du module n'y change rien, c'est l'écart qui décide.
- Règle : tirer p et q indépendamment, rejeter si |p−q| < 2^(bits/2−100).

## 7. Le facteur partagé : la faiblesse qui ne se voit pas sur une clé seule
- gcd(n₁, n₂) = p casse deux clés d'un coup.
- Naïf : N²/2 pgcd. Bernstein : arbre des produits + arbre des restes,
  O(N log² N) — expliquer l'astuce du carré qui rend la division exacte.
- Cas réel : Heninger et al. 2012, des centaines de milliers de clés.

## 8. **GRAPHIQUE 3 — `gcd_scaling.png`**
- Gauche : les deux courbes, 3 200 clés en moins de deux secondes.
- Droite : 100 % des clés touchées retrouvées, 0 faux positif.
- Message : ne dépend **ni** de la taille des clés **ni** de la puissance de
  l'attaquant, seulement de la qualité de l'aléa.

## 9. Les trois attaques restantes, en une diapositive
- Pollard p−1 : p−1 puissance-friable (insister sur la nuance friable /
  puissance-friable, c'est un point que les tests ont révélé).
- Pollard ρ : √p pas, la seule générique, atteint ~40 bits ici.
- Wiener : d < n^(1/4)/3, 38 réduites suffisent ; symptôme = e énorme.

## 10. La matrice attaque × scénario (`scenario_matrix.png`)
- Diagonale nette ; la clé saine résiste à tout.
- Deux recouvrements instructifs : petits facteurs attrapés par 3 attaques ;
  colonne « facteur 40 bits » (premier sûr) qui isole ρ de p−1.

## 11. Le triage et le défi
- Ordre : coût d'un **succès** croissant, budget par attaque.
- Démo (ou capture) : 7 clés sur 8 cassées sur le jeu d'essai.
- Résultat sur la clé de l'enseignant : **à compléter**.

## 12. Recommandations et limites
- 2048 bits ; p, q indépendants ; CSPRNG ; e = 65537 et d qui en découle ; OAEP ;
  auditer son parc au GCD par lots.
- Limites assumées : budgets finis, 256 bits, pas d'ECM ni de NFS, PRNG ensemencé.

---

## Questions probables à préparer
- Pourquoi l'élévation au carré dans l'arbre des restes ?
- Pourquoi ρ échoue-t-il sur une puissance de premier ?
- Friable vs puissance-friable : où est la différence dans le code ?
- Pourquoi Wiener échoue-t-il dès que d dépasse n^(1/4)/3 ?
- Pourquoi le laboratoire utilise-t-il un PRNG ensemencé alors qu'il recommande
  l'inverse ?
