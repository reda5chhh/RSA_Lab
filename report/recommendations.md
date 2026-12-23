# Recommandations de génération de clés RSA

Toutes les affirmations de ce document proviennent des mesures du laboratoire
(`data/results/*.csv`, reproduites par `make experiments`). Les temps sont ceux
d'une machine de bureau, en Python pur ; ce qui compte est la **forme** des
courbes, pas la valeur absolue. Les clés de la matrice font 256 bits, taille
volontairement faible pour que les attaques aboutissent pendant un TP.

## 1. Ce que les mesures montrent

### Division successive : la taille du module suffit, et elle seule

`trial_vs_size.csv` : le temps médian passe d'environ 0,2 ms à 24 bits à une dizaine de
secondes à 56 bits, soit un doublement tous les 2 bits, exactement la pente `2^(b/2)`
attendue (figure `trial_vs_size.png`). Extrapoler cette droite à 2048 bits donne
un temps supérieur à l'âge de l'univers.

**Condition de réussite :** un facteur réellement petit. Dans la matrice,
l'attaque ne gagne que la colonne « facteur 22 bits » (295 ms, 1 270 904
divisions testées) et échoue partout ailleurs en épuisant son quota de 2
millions d'itérations. Elle ne casse donc **jamais** une clé dont les deux
facteurs sont de taille normale.

**Recommandation :** tirer p et q de même taille, `bits/2` chacun. C'est gratuit
et cela élimine toute cette famille d'attaques.

### Fermat : c'est l'écart |p − q| qui décide, pas la taille de n

`fermat_vs_gap.csv` : à module constant (128 bits), le nombre d'itérations suit
`(p−q)² / (8√n)` sur plus de sept ordres de grandeur, avec un écart relatif
inférieur à 1 % dès que le compte dépasse quelques itérations. Pour un écart de
2^33, une seule itération suffit ; pour 2^45, il en faut 9 783 779 (3,8 s).

**Condition de réussite :** |p − q| de l'ordre de n^(1/4). Pour un n de 128 bits,
le décrochage se produit vers 2^34 ≈ n^(0,27) : en dessous, la factorisation est
instantanée. Dans la matrice, Fermat casse « primes proches » (écart 2^32) en
moins d'une milliseconde et échoue sur les sept autres colonnes, où il épuise ses
5 secondes.

**Recommandation :** tirer p et q **indépendamment**, puis rejeter la paire si
|p − q| < 2^(bits/2 − 100), marge conseillée par le FIPS 186-5. Ne jamais
générer q en cherchant « le prochain premier après p ».

### GCD par lots : le risque croît avec la taille du parc, pas avec celle des clés

`gcd_scaling.csv` : la recherche naïve sur toutes les paires coûte environ une
seconde pour 1 600 clés et croît en N² ; le GCD par lots traite 3 200 clés en
moins de deux secondes, en croissant quasi linéairement. `gcd_detection.csv` : sur 200 clés, de 1 à 50
primes partagés plantés, **toutes** les clés touchées sont retrouvées (2, 4, 10,
20, 40 puis 100 clés) et **aucun faux positif** n'apparaît.

**Condition de réussite :** deux clés du parc partageant un facteur, ce qui ne
dépend que de la qualité de l'aléa au moment de la génération. L'attaque ne
coûte rien à l'attaquant : la figure montre qu'un parc de plusieurs milliers de
clés se vérifie en quelques secondes. Une clé de 4096 bits n'y résiste pas mieux
qu'une clé de 512 bits.

**Recommandation :** utiliser un CSPRNG correctement initialisé
(`secrets`/`/dev/urandom`), jamais un PRNG déterministe comme celui de ce
laboratoire ; ne jamais générer de clés avant que l'entropie du système soit
disponible (le cas typique des équipements embarqués au premier démarrage).
Côté défense, passer périodiquement son propre parc au GCD par lots : le code de
`rsalab/attacks/gcd.py` sert aussi bien à l'audit qu'à l'attaque.

### Pollard p−1 : c'est la structure de p − 1 qui décide

Matrice : l'attaque casse « p-1 friable » (p − 1 est 10 000-friable) en 10,5 ms
et 1 118 itérations, alors qu'elle échoue sur la clé saine après avoir traité
tous les premiers jusqu'à 100 000 puis la seconde phase jusqu'à 2 000 000
(1,44 s). Elle gagne aussi la colonne « facteur 22 bits » (224 ms), car p − 1
est alors mécaniquement petit donc friable.

Attention à la nuance mise en évidence par les tests : l'attaque exige que
p − 1 soit **puissance-friable** (toute puissance de premier divisant p − 1 est
≤ B1), pas seulement friable. Le générateur `smooth_prime` du laboratoire
respecte cette propriété ; c'est pourquoi la colonne tombe en quelques
millisecondes.

**Condition d'échec :** un seul grand facteur premier dans p − 1 suffit. La
colonne « facteur 40 bits » le démontre : le facteur planté est un **premier
sûr** (p − 1 = 2r avec r premier), et p−1 échoue alors que rho réussit.

**Recommandation :** en pratique, un premier de 1024 bits tiré au hasard a une
probabilité négligeable d'avoir un p − 1 friable ; l'exigence historique de
« premiers forts » n'est utile que si l'on soupçonne un générateur biaisé. La
vraie règle est donc : ne pas construire p à partir d'un produit de petits
premiers.

### Pollard rho : la seule attaque générique du lot, et elle reste exponentielle

Matrice : rho casse le facteur de 22 bits en 3,3 ms (2 048 itérations) et celui
de 40 bits en 1,24 s (783 232 itérations) — un facteur 380 en temps pour 18 bits
de plus, cohérent avec le coût en √p. Sur toutes les autres colonnes, y compris
la clé saine, il épuise ses 5 secondes.

**Condition de réussite :** un facteur de quelques dizaines de bits. En
extrapolant la pente √p, atteindre un facteur de 128 bits demanderait environ
2^64 itérations : hors de portée.

**Recommandation :** là encore, deux facteurs de taille égale et pleine. Aucune
propriété « magique » n'est nécessaire, seule la taille compte.

### Wiener : un d trop petit annule toute la sécurité

Matrice : 38 convergents suffisent (moins de 0,1 ms) pour casser la clé à petit
d, quelle que soit la taille du module. Sur les autres colonnes, l'attaque
s'arrête immédiatement faute de convergent valide.

**Condition de réussite :** d < n^(1/4)/3. Le symptôme visible est un **e de la
taille de n** : une clé publique dont l'exposant est énorme doit immédiatement
éveiller le soupçon.

**Recommandation :** ne jamais choisir d en premier pour accélérer le
déchiffrement. Fixer e = 65537 et laisser d en découler ; pour accélérer,
utiliser le théorème des restes chinois, qui ne réduit pas la taille de d.

### Petit e sans bourrage : ce n'est plus de la factorisation

Matrice : la racine e-ième exacte retrouve le message en une itération, sans
toucher à n. L'échec sur les autres colonnes porte la bonne raison : « c n'est
pas une puissance e-ième parfaite ».

**Condition de réussite :** m^e < n, c'est-à-dire un message court avec e = 3 et
pas de bourrage. La clé elle-même reste intacte : c'est le chiffrement, pas la
clé, qui est en cause.

**Recommandation :** toujours utiliser un bourrage aléatoire (RSA-OAEP). Le RSA
« scolaire » implémenté dans `rsalab/core.py` est à usage pédagogique
uniquement.

## 2. Règles de génération qui découlent des mesures

1. **Taille** : 2048 bits au minimum (3072 pour du long terme), p et q de
   `bits/2` bits chacun, bit de poids fort imposé.
2. **Indépendance** : p et q tirés séparément d'un CSPRNG ; rejet si
   |p − q| < 2^(bits/2 − 100).
3. **Entropie** : jamais de génération avant disponibilité d'une vraie source
   d'aléa ; c'est la seule défense contre le GCD par lots.
4. **Exposants** : e = 65537 ; d déduit de e, jamais l'inverse ; vérifier
   d > n^(1/4) à la génération.
5. **Chiffrement** : OAEP obligatoire ; aucun chiffrement direct d'entier.
6. **Audit** : passer son parc de modules au GCD par lots — c'est quasi gratuit
   (3 200 clés en moins de deux secondes) et cela détecte 100 % des collisions sans faux positif.

## 3. Limites de ces conclusions

- Les clés mesurées font 256 bits (sauf les expériences dédiées : 128 bits pour
  Fermat, 24 à 56 bits pour la division successive). Les **pentes** mesurées
  s'extrapolent, pas les temps.
- Les budgets sont de 5 s par cellule : « échec » signifie « échec dans ce
  budget », jamais « impossible ».
- Le catalogue d'attaques est partiel : ECM, le crible quadratique et le crible
  algébrique (NFS), qui sont les vraies menaces sur les modules de 512 à 829
  bits déjà cassés publiquement, ne sont pas implémentés ici.
- Tous les tirages sont issus d'un PRNG ensemencé pour la reproductibilité, ce
  qui serait inacceptable en production.
- Sont reproductibles à l'identique : les clés, les verdicts, et le nombre
  d'itérations des attaques qui réussissent. Ne le sont pas : les temps, et le
  nombre d'itérations atteint par une attaque qui expire.
