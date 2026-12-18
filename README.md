# Audit Externe — GABX NEXUS-CRYPT (GNX-01 / GNX-P1600 v2.1)

**Version figée pour audit :** `v0.12.0-audit`  
**Périmètre :** Permutation cryptographique GNX-P1600, primitif expérimental GNX-HASH, communications hybrides post-quantiques et mécanismes de durcissement.

---

## 1. Architecture et périmètre d'audit
Les auditeurs doivent concentrer leur analyse sur les composants critiques suivants :

* `cryptanalysis/engine/gnx_p1600_v2_1.py` — Implémentation de référence de la permutation 1600 bits.
* `cryptanalysis/service.py` — Orchestration des campagnes de cryptanalyse (avalanche, différentiel, linéaire, intégral, algébrique).
* `gnx/gnx_hash.py` — Construction éponge 1024 bits (composant expérimental isolé).
* `gnx/gnx_blockchain.py` — Gestion et vérification d'intégrité de la chaîne.
* `gnx/gnx_secure_comms.py` & `pq_hybrid_comms.py` — Canaux de communication sécurisés et hybrides.
* `cascade_shield.py`, `forensic_ram_shield.py`, `gnx_hardening_guard.py`, `gnx_usb.py` — Protections mémoire, durcissement et sécurité matérielle.
* `active_shield_audit.py` & `gnx_security_audit.py` — Scripts d'auto-diagnostic et d'audit interne.
* `REPORTS/CRYPTANALYSIS/avalanche_test.json` — Résultats empiriques de référence.

*(Note : Les fichiers `*_ui.py` et `gnx_gui.py` concernent uniquement l'interface graphique utilisateur.)*

---

## 2. Installation et exécution

**Prérequis :** Python 3.10+ (minimum 2 Go de RAM disponibles pour les tests de cryptanalyse).

``bash
# 1. Cloner le dépôt et se placer sur le tag d'audit
git clone <URL_DU_DEPOT>
cd gabx-nexus-crypt-audit
git checkout v0.12.0-audit

# 2. Créer un environnement virtuel et installer les dépendances
python -m venv venv
venv\Scripts\activate  # Sur Linux/macOS : source venv/bin/activate
pip install -r requirements.txt

# 3. Lancer l'interface ou les diagnostics
python gnx_security_audit.py
``

---

## 3. Points d'attention spécifiques pour l'audit
1. **Résistance aux canaux auxiliaires :** Vérifier l'exécution en temps constant (*constant-time*) de la permutation dans `gnx_p1600_v2_1.py`.
2. **Isolation cryptographique :** Confirmer la séparation stricte entre le composant expérimental `GNX-HASH` et les primitives standards en production.
3. **Protection mémoire :** Évaluer l'efficacité de `forensic_ram_shield.py` pour l'effacement des données sensibles en RAM.

---

## 4. Remontée des observations
Merci d'ouvrir une **Issue** privée sur ce dépôt pour chaque vulnérabilité ou recommandation en précisant :
* Le fichier et les numéros de lignes concernés.
* La sévérité estimée (Critique, Élevée, Moyenne, Mineure).
* Un scénario de reproduction (*Proof of Concept*).
