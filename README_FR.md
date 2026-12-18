GABX NEXUS-CRYPT GNX-01 — VERSION 0.11.3

# GABX NEXUS-CRYPT GNX-01 — v0.8.2

## Lancement sous Windows
Double-cliquez sur `LANCER_GNX.bat`. Python 3.10 ou plus récent est recommandé.

## Interface
Tableau de bord GNX-P1600 v2.1, chiffrement AES-256-GCM, dérivation Scrypt, GNX-HASH expérimental et laboratoire de cryptanalyse. Les analyses non implémentées sont signalées comme indisponibles et aucun résultat fictif n’est affiché.

## Installation des dépendances
`python -m pip install -r requirements.txt`

Les rapports PDF nécessitent ReportLab. Les indicateurs CPU/RAM nécessitent psutil (facultatif).

**Note de sécurité :** GNX-P1600 v2.1 est un moteur expérimental de recherche et n’est pas présenté comme un algorithme validé pour protéger des données sensibles. Le chiffrement de fichiers reste AES-256-GCM.


Correction v0.9.4 : logo GABX vert redimensionné avec conservation de ses proportions (plus de rognage), et titre GNX-P1600 centré indépendamment des éléments latéraux de l’en-tête.


Correction v0.9.6 : le texte de statut long passe à la ligne au lieu d’être tronqué ; les boutons Chiffrer/Déchiffrer conservent des cadenas visuellement distincts (fermé/ouvert) ; l’image décorative de la puce est remplacée par un graphique glissant CPU/RAM alimenté par les mesures système réelles (mise à jour toutes les 2 secondes). Ce graphique représente les performances de l’ordinateur, pas l’entropie cryptographique.

Correction v0.9.9 : descriptions des huit modules du GNX Cryptographic Security Lab agrandies et mieux espacées, avec largeur de retour à la ligne adaptée aux cartes ; légendes CPU/RAM déplacées vers la droite pour ne plus chevaucher l’axe vertical du graphique.

Correction v0.10.1 : libellé du module GNX-DC raccourci en « Analyse différentielle » pour éviter le contact avec le bord inférieur de la tuile et harmoniser les huit modules.


## Version 0.11.0 — tableau de bord dynamique
- Progression de campagne synchronisée avec les étapes rapportées par les moteurs d'analyse.
- Mise à jour automatique de « Derniers résultats » après chaque analyse terminée.
- États « MESURÉ » et « RAPPORT ILLISIBLE » : aucun PASS ou niveau de vulnérabilité n'est inventé.
- Journal du tableau de bord synchronisé avec le démarrage, la fin et les erreurs des campagnes.
- Barre d'état et compteur des analyses en cours mis à jour pendant l'exécution.


Correctifs v0.11.3 : sécurisation de stdout/stderr lorsqu'ils sont absents ou associés à un descripteur fermé lors du lancement de l'interface ; fenêtre modale d'erreur GNX personnalisée (fond #0B192C, bordure rouge #E74C3C).


## Diagnostic v0.11.6
En cas d'échec d'une analyse, la trace Python complète est enregistrée dans `REPORTS/CRYPTANALYSIS/last_exception.txt` et affichée dans le Centre GNX. Transmettez ce fichier pour identifier la ligne exacte responsable.
