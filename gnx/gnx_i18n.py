from __future__ import annotations
CURRENT_LANG = 'fr'
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

FR_TO_EN = {
    "Tableau de bord": "Dashboard",
    "Chiffrement / Déchiffrement": "Encryption / Decryption",
    "Comms Sécurisées": "Secure Comms",
    "Registre Blockchain": "Blockchain Ledger",
    "Résultats & Rapports": "Results & Reports",
    "Configuration": "Settings",
    "À propos": "About",
    "Tableau de bord — GNX-P1600 v2.1": "Dashboard — GNX-P1600 v2.1",
    "État du moteur cryptographique": "Cryptographic Engine Status",
    "Paramètres de GNX-P1600 v2.1": "GNX-P1600 v2.1 Parameters",
    "GNX-P1600 v2.1 : référence chargée": "GNX-P1600 v2.1: reference loaded",
    "Permutation : fonctions directe et inverse disponibles": "Permutation: forward and inverse functions available",
    "S-box GF(2^5) : 32 entrées": "S-box GF(2^5): 32 entries",
    "Constantes de tour : 16 tours définis": "Round constants: 16 rounds defined",
    "Code : moteur de référence intégré": "Code: integrated reference engine",
    "Taille de l'état": "State size",
    "1 600 bits (25 × 64 bits)": "1,600 bits (25 × 64 bits)",
    "Nombre de tours": "Number of rounds",
    "Fonctions": "Functions",
    "Permutation / permutation inverse": "Permutation / inverse permutation",
    "Degré algébrique": "Algebraic degree",
    "À caractériser expérimentalement": "To be experimentally characterized",
    "25 mots (mélange & diffusion)": "25 words (mixing & diffusion)",
    "CPU / RAM : charge système mesurée": "CPU / RAM: measured system load",
    "Actions rapides": "Quick Actions",
    "Chiffrer": "Encrypt",
    "Déchiffrer": "Decrypt",
    "Hasher": "Hash",
    "Dériver une clé": "Derive Key",
    "Calculer un MAC": "Compute MAC",
    "Analyse différentielle": "Differential analysis",
    "Cryptanalyse linéaire": "Linear cryptanalysis",
    "Cryptanalyse algébrique": "Algebraic cryptanalysis",
    "Analyse des collisions": "Collision analysis",
    "Analyse des préimages": "Preimage analysis",
    "Diffusion & avalanche": "Diffusion & avalanche",
    "Analyse structurelle": "Structural analysis",
    "Cryptanalyse intégrale": "Integral cryptanalysis",
    "Derniers résultats": "Latest Results",
    "Journal d'exécution": "Execution Log",
    "Échantillons": "Samples",
    "Résultat": "Result",
    "Détails": "Details",
    "MESURÉ": "MEASURED",
    "En attente": "Idle",
    "Générer le rapport PDF": "Generate PDF Report",
    "Lancer une campagne": "Run Campaign",
    "ANALYSES DISPONIBLES": "AVAILABLE ANALYSES",
    "02 DIFFÉRENTIELLE": "02 DIFFERENTIAL",
    "03 LINÉAIRE": "03 LINEAR",
    "EN DÉVELOPPEMENT": "IN DEVELOPMENT",
    "Algébrique": "Algebraic",
    "Structurelle": "Structural",
    "CONSOLE DES RÉSULTATS": "RESULTS CONSOLE",
    "OUVRIR LES RAPPORTS": "OPEN REPORTS",
    "Sélectionner un fichier": "Select a file",
    "Fermer": "Close",
    "Exécuter": "Run",
    "Exporter": "Export",
}
EN_TO_FR = {v: k for k, v in FR_TO_EN.items()}

PARTIAL = [
    ("Empreinte souveraine", "Sovereign fingerprint"),
    ("Partenaire :", "Partner:"),
    ("A.I.D.H — Action Intégrale pour le Développement Humain", "A.I.D.H — Action Intégrale pour le Développement Humain (Integral Action for Human Development)"),
    ("© 2026 GABX TECHNOLOGY & A.I.D.H. Tous droits réservés.", "© 2026 GABX TECHNOLOGY & A.I.D.H. All rights reserved."),
    ("🗑 Effacer", "🗑 Clear"),
    ("Tableau des résultats réinitialisé — prêt pour une nouvelle campagne.", "Results table cleared — ready for a new campaign."),
    ("🔍 AUDIT FICHIER & ENTROPIE", "🔍 FILE & ENTROPY AUDIT"),
    ("GNX Security Lab | Audit d'Entropie & Intégrité de Fichier", "GNX Security Lab | File Entropy & Integrity Audit"),
    ("LABORATOIRE D'AUDIT DE SÉCURITÉ & ENTROPIE GNX-01", "GNX-01 SECURITY & ENTROPY AUDIT LABORATORY"),
    ("Analyse statistique de Shannon (0–8 bits/octet), détection de structure et empreinte gnx_hash", "Shannon statistical analysis (0–8 bits/byte), structure detection & gnx_hash digest"),
    ("🔍 Auditer un fichier (Entropie & Hash)", "🔍 Audit a File (Entropy & Hash)"),
    ("HAUTE ENTROPIE (Chiffrement ou compression forte détecté) ✓", "HIGH ENTROPY (Strong encryption or compression detected) ✓"),
    ("ENTROPIE MOYENNE (Données structurées ou texte en clair)", "MEDIUM ENTROPY (Structured data or plaintext)"),
    ("GNX-P1600 v2.1 | Simulateur de Permutation 1 600 bits", "GNX-P1600 v2.1 | 1,600-bit Permutation Simulator"),
    ("MOTEUR DE PERMUTATION GNX-P1600 v2.1 (1 600 BITS)", "GNX-P1600 v2.1 PERMUTATION ENGINE (1,600 BITS)"),
    ("25 mots de 64 bits • 16 tours • S-box bijective GF(2^5) • Exécution directe & inverse", "25 64-bit words • 16 rounds • Bijective GF(2^5) S-box • Forward & Inverse execution"),
    ("État initial (200 octets / 400 caractères hexadécimaux) :", "Initial State (200 bytes / 400 hex characters):"),
    ("Résultat de la permutation & Audit de réversibilité :", "Permutation Output & Reversibility Audit:"),
    ("🎲 Nouvel état 1600-bit", "🎲 New 1600-bit State"),
    ("▶ Permutation directe (16 tours)", "▶ Forward Permutation (16 rounds)"),
    ("◀ Permutation inverse", "◀ Inverse Permutation"),
    ("✓ Vérifier bijection P⁻¹(P(X))", "✓ Verify Bijection P⁻¹(P(X))"),
    ("Permutation directe (16 tours) exécutée sur 1 600 bits ✓", "Forward permutation (16 rounds) executed on 1,600 bits ✓"),
    ("Permutation inverse (16 tours) exécutée ✓", "Inverse permutation (16 rounds) executed ✓"),
    ("VALIDÉ (100 % réversible) ✓", "VALIDATED (100% reversible) ✓"),
    ("Go", "GB"),
    ("Supports détectés :", "Detected drives:"),
    ("volume(s), dont", "volume(s), including"),
    ("amovible(s) signalé(s).", "removable flagged."),
    ("Tests : 0 en cours", "Tests: 0 running"),
    ("En attente", "Idle"),
    ("Générer le rapport PDF", "Generate PDF Report"),
    ("Lancer une campagne", "Run Campaign"),
    ("Campagne complète", "Full Campaign"),
    ("Rapport PDF", "PDF Report"),
    ("≡ Générer le rapport PDF", "≡ Generate PDF Report"),
    ("Enregistrer le rapport PDF GNX-01", "Save GNX-01 PDF Report"),
    ("Fichier PDF", "PDF File"),
    ("Erreur Rapport PDF", "PDF Report Error"),
    ("Impossible de générer le PDF :", "Unable to generate PDF:"),
    ("Mesures de cryptanalyse synchronisées avec le tableau des résultats.", "Cryptanalysis measurements synchronized with the results table."),
    ("résultat(s) de cryptanalyse chargé(s) depuis les rapports enregistrés.", "cryptanalysis result(s) loaded from recorded reports."),
    ("Test exploratoire de somme XOR sur un sous-espace affine d'entrée de dimension 5.", "Exploratory XOR-sum test on a 5-dimensional affine input subspace."),
    ("Le test fait varier les cinq bits de poids faible du mot 0 de l'état ; il ne s'agit pas d'une saturation directe et isolée de S-box.", "The test varies the five least significant bits of state word 0; this is not a direct isolated S-box saturation."),
    ("Moteur C constant-time vérifié (assembleur audité) ; usage expérimental/recherche uniquement (requiert un mode AEAD/Sponge validé pour la production).", "Verified constant-time C engine (audited assembly); experimental/research use only (requires a validated AEAD/Sponge mode for production)."),
    ("Dépistage statistique sur masques aléatoires ; les biais observés nécessitent une validation indépendante et ne constituent pas une preuve de vulnérabilité ou de sécurité.", "Statistical screening on random masks; observed biases require independent validation and do not constitute proof of vulnerability or security."),
    ("Mesure expérimentale de propagation différentielle ; ce n'est pas une cryptanalyse différentielle complète ni une preuve de sécurité.", "Experimental differential propagation measurement; this is neither a full differential cryptanalysis nor a security proof."),
    ("Analyse :", "Analysis:"),
    ("Détails mesurés :", "Measured details:"),
    ("Moteur :", "Engine:"),
    ("Mesure expérimentale de diffusion de la permutation ; ne constitue pas une preuve de sécurité.", "Experimental diffusion measurement of the permutation; does not constitute a security proof."),
    ("Vérification & Audit des Résultats GNX-01", "GNX-01 Results Verification & Audit"),
    ("Détails de l'analyse —", "Analysis Details —"),
    ("Différentielle", "Differential"),
    ("Linéaire", "Linear"),
    ("Biais max. :", "Max bias:"),
    ("Mesures enregistrées", "Recorded measurements"),
    ("Échantillons :", "Samples:"),
    ("Statut :", "Status:"),
    ("Résultat :", "Result:"),
    ("Chaîne valide et intègre", "Chain valid and intact"),
    ("blocs vérifiés via gnx_hash", "blocks verified via gnx_hash"),
    ("🔍 Vérifier les résultats", "🔍 Verify Results"),
    ("AUDIT & VÉRIFICATION DES RÉSULTATS CRYPTANALYTIQUES", "CRYPTANALYTIC RESULTS AUDIT & VERIFICATION"),
    ("Double-cliquez sur une ligne pour inspecter son rapport JSON complet", "Double-click a row to inspect its full JSON report"),
    ("FICHE TECHNIQUE :", "TECHNICAL SHEET:"),
    ("Source du rapport :", "Report source:"),
    ("Intégrité Blockchain :", "Blockchain Integrity:"),
    ("04  ALGÉBRIQUE", "04  ALGEBRAIC"),
    ("05  COLLISIONS", "05  COLLISIONS"),
    ("06  PRÉIMAGES", "06  PREIMAGES"),
    ("07  STRUCTURELLE", "07  STRUCTURAL"),
    ("08  INTÉGRALE", "08  INTEGRAL"),
    ("Degré ANF & S-box GF(2^5)", "ANF Degree & GF(2^5) S-box"),
    ("4 096 empreintes gnx_hash", "4,096 gnx_hash digests"),
    ("2 048 vecteurs cibles", "2,048 target vectors"),
    ("Symétrie & points fixes", "Symmetry & fixed points"),
    ("Saturation cube 256 états", "256-state cube saturation"),
    ("moyenne :", "average:"),
    ("Rapport :", "Report:"),
    ("· moyenne :", "· average:"),
    ("📄 PDF", "📄 PDF"),
    ("▶ Campagne complète", "▶ Full Campaign"),
    ("Analyse LINEAR terminée — mesures enregistrées à", "LINEAR analysis completed — measurements recorded at"),
    ("LINEAR terminé · rapport sauvegardé", "LINEAR completed · report saved"),
    ("Tests : 0 en cours", "Tests: 0 running"),
    ("Campagne complète terminée", "Full Campaign Completed"),
    ("Les 8 analyses cryptographiques ont été exécutées avec succès ✓", "All 8 cryptographic analyses executed successfully ✓"),
    ("Rapport PDF généré", "PDF Report Generated"),
    ("Rapport PDF créé avec succès :", "PDF report successfully created:"),
    ("02 DIFFÉRENTIELLE", "02 DIFFERENTIAL"),
    ("03 LINÉAIRE", "03 LINEAR"),
    ("Algébrique", "Algebraic"),
    ("Structurelle", "Structural"),
    ("Les analyses portent sur la permutation GNX-P1600 v2.1 et ne valident pas à elles seules", "Analyses target the GNX-P1600 v2.1 permutation and do not alone validate"),
    ("une construction de chiffrement ou de hachage complète.", "a complete encryption or hashing construction."),
    ("CONFIGURATION DU LABORATOIRE GNX-01", "GNX-01 LABORATORY SETTINGS"),
    ("Paramètres opérationnels du moteur cryptographique et des audits", "Operational parameters of the cryptographic engine and security audits"),
    ("Identifiant de l'opérateur (Signature Blockchain & Rapports) :", "Operator Identifier (Blockchain & Reports Signature):"),
    ("Nombre d'échantillons par défaut (Campagnes de cryptanalyse) :", "Default Sample Count (Cryptanalysis Campaigns):"),
    ("Dossier d'exportation des rapports PDF & JSON :", "PDF & JSON Reports Export Folder:"),
    ("Parcourir", "Browse"),
    ("Activer l'effacement sécurisé (3 passes aléatoires) après chiffrement de fichier", "Enable secure file wiping (3 random passes) after file encryption"),
    ("💾 Enregistrer les paramètres", "💾 Save Settings"),
    ("Configuration enregistrée", "Settings Saved"),
    ("Les paramètres de GNX-01 ont été sauvegardés avec succès ✓", "GNX-01 settings have been saved successfully ✓"),
    ("Version 0.11.6 • Laboratoire d'Ingénierie Cryptographique & Sécurité Numérique", "Version 0.11.6 • Cryptographic Engineering & Digital Security Laboratory"),
    ("Développeur :", "Developer:"),
    ("Architecture Centrale :", "Core Architecture:"),
    ("Chiffrement & Intégrité :", "Encryption & Integrity:"),
    ("Communications Sécurisées :", "Secure Communications:"),
    ("Traçabilité & Preuves :", "Traceability & Proofs:"),
    ("Statut du Projet :", "Project Status:"),
    ("GNX-P1600 v2.1 (État 1 600 bits, 25 mots × 64 bits, 16 tours)", "GNX-P1600 v2.1 (1,600-bit state, 25 words × 64 bits, 16 rounds)"),
    ("Échange éphémère X25519 ECDH + HKDF-SHA256", "Ephemeral X25519 ECDH Key Exchange + HKDF-SHA256"),
    ("Couche Blockchain locale immuable chaînée par gnx_hash", "Immutable local Blockchain layer chained via gnx_hash"),
    ("Prototype avancé en phase de validation cryptographique indépendante", "Advanced prototype undergoing independent cryptographic validation"),
    ("🌐 Visiter le site officiel GABX TECHNOLOGY", "🌐 Visit Official GABX TECHNOLOGY Website"),
    ("GNX-CC — Analyse des Collisions (Résistance Birthdays & Troncature)", "GNX-CC — Collision Analysis (Birthday & Truncation Resistance)"),
    ("Recherche empirique de collisions partielles sur des empreintes gnx_hash tronquées (24/32 bits).", "Empirical search for partial collisions on truncated gnx_hash digests (24/32 bits)."),
    ("▶ Lancer le test de collisions", "▶ Run Collision Test"),
    ("GNX-IC — Cryptanalyse Intégrale (Propagation Cube / Saturation)", "GNX-IC — Integral Cryptanalysis (Cube / Saturation Propagation)"),
    ("Évaluation de la somme XOR sur un sous-espace actif de 256 entrées pour vérifier l'équilibre des bits.", "Evaluation of XOR sum over an active 256-input subspace to verify bit balance."),
    ("▶ Lancer l'analyse intégrale", "▶ Run Integral Analysis"),
    ("GNX-AC — Cryptanalyse Algébrique (Degré ANF & Monômes)", "GNX-AC — Algebraic Cryptanalysis (ANF Degree & Monomials)"),
    ("Estimation du degré algébrique non linéaire de la S-box 5-bit et du mélange après plusieurs tours.", "Estimation of nonlinear algebraic degree of the 5-bit S-box and multi-round mixing."),
    ("▶ Évaluer la complexité algébrique", "▶ Evaluate Algebraic Complexity"),
    ("GNX-SC — Analyse Structurelle (Symétrie & Points Fixes)", "GNX-SC — Structural Analysis (Symmetry & Fixed Points)"),
    ("Détection d'invariants de rotation, de points fixes et de biais de symétrie sur l'état de 1 600 bits.", "Detection of rotational invariants, fixed points, and symmetry biases on the 1,600-bit state."),
    ("▶ Exécuter l'audit structurel", "▶ Run Structural Audit"),
    ("GNX-PC — Analyse des Préimages (Inversion & Entropie)", "GNX-PC — Preimage Analysis (Inversion & Entropy)"),
    ("Test de résistance à la recherche de préimage cible et mesure de dispersion sur 2 048 candidats.", "Target preimage search resistance test and dispersion measurement over 2,048 candidates."),
    ("▶ Tester la résistance aux préimages", "▶ Test Preimage Resistance"),
    ("Module prêt. Cliquez sur le bouton ci-dessous pour exécuter les mesures.", "Module ready. Click the button below to execute measurements."),
    ("Échantillons testés :", "Samples tested:"),
    ("empreintes souveraines", "sovereign digests"),
    ("Collisions détectées sur préfixe 24-bit :", "Collisions detected on 24-bit prefix:"),
    ("Sous-espace saturé :", "Saturated subspace:"),
    ("Saturation complète atteinte ✓", "Full saturation reached ✓"),
    ("Vecteurs aléatoires audités :", "Random vectors audited:"),
    ("Points fixes détectés", "Fixed points detected"),
    ("Poids de Hamming moyen :", "Average Hamming weight:"),
    ("Candidats testés :", "Candidates tested:"),
    ("Correspondances partielles :", "Partial matches:"),
    ("GNX-KDF — DÉRIVATION DE CLÉ CRYPTOGRAPHIQUE", "GNX-KDF — CRYPTOGRAPHIC KEY DERIVATION"),
    ("Dérivation résistante au matériel (Scrypt N=2^14) renforcée par empreinte gnx_hash", "Memory-hard derivation (Scrypt N=2^14) reinforced with gnx_hash digest"),
    ("Phrase secrète / Mot de passe :", "Passphrase / Password:"),
    ("Sel aléatoire (Hexadécimal) :", "Random Salt (Hexadecimal):"),
    ("Nouveau sel", "New Salt"),
    ("🔑 Dériver la clé 256 bits", "🔑 Derive 256-bit Key"),
    ("Clé dérivée 256-bit (Hex) :", "Derived 256-bit Key (Hex):"),
    ("Veuillez saisir un mot de passe.", "Please enter a password."),
    ("GNX-MAC — AUTHENTIFICATION & INTÉGRITÉ DE MESSAGE", "GNX-MAC — MESSAGE AUTHENTICATION & INTEGRITY"),
    ("Construction HMAC souveraine basée sur la fonction de hachage GNX-HASH", "Sovereign HMAC construction based on the GNX-HASH function"),
    ("Clé secrète partagée :", "Shared Secret Key:"),
    ("Message à authentifier :", "Message to authenticate:"),
    ("Données critiques GABX TECHNOLOGY", "Critical data GABX TECHNOLOGY"),
    ("🛡 Calculer le MAC", "🛡 Compute MAC"),
    ("✓ Vérifier le MAC", "✓ Verify MAC"),
    ("Signature MAC valide : message authentique et non modifié ✓", "Valid MAC signature: message authentic and unmodified ✓"),
    ("Signature MAC invalide : clé incorrecte ou message altéré !", "Invalid MAC signature: wrong key or tampered message!"),
    ("GNX-AEAD-256 — CHIFFREMENT AUTHENTIFIÉ AVEC DONNÉES ASSOCIÉES", "GNX-AEAD-256 — AUTHENTICATED ENCRYPTION WITH ASSOCIATED DATA"),
    ("Confidentialité + Intégrité + Authentification des métadonnées (AAD)", "Confidentiality + Integrity + Associated Data Authentication (AAD)"),
    ("Clé AEAD 256-bit (64 caractères hex) :", "256-bit AEAD Key (64 hex chars):"),
    ("Générer clé", "Generate Key"),
    ("Données associées authentifiées (AAD — non chiffrées mais protégées) :", "Authenticated Associated Data (AAD — unencrypted yet protected):"),
    ("Texte en clair / Paquet chiffré :", "Plaintext / Encrypted Packet:"),
    ("Message confidentiel protégé par GNX-AEAD-256.", "Confidential message protected by GNX-AEAD-256."),
    ("🔒 Chiffrer (AEAD)", "🔒 Encrypt (AEAD)"),
    ("🔓 Déchiffrer & Vérifier", "🔓 Decrypt & Verify"),
    ("Déchiffrement et vérification AAD réussis ✓", "Decryption and AAD verification succeeded ✓"),
    ("Échec d'authentification : clé, AAD ou texte chiffré invalide.", "Authentication failed: invalid key, AAD, or ciphertext."),
    ("Ce moteur n'est pas encore implémenté. Il sera activé dans une prochaine version ; aucun résultat fictif n'est affiché.", "This engine is not yet implemented. It will be activated in a future release; no synthetic result is displayed."),
    ("Le coffre utilise AES-256-GCM.", "The vault uses AES-256-GCM."),
    ("Module autonome non implémenté.", "Standalone module not yet implemented."),
    ("Moteur de référence GNX-P1600 v2.1 • analyses expérimentales intégrées", "Reference engine GNX-P1600 v2.1 • integrated experimental analyses"),
    ("1 600 perturbations d'un bit", "1,600 single-bit perturbations"),
    ("6 400 essais de propagation", "6,400 propagation trials"),
    ("512 états • 128 masques", "512 states • 128 masks"),
    ("Intégrale / différentielle tronquée", "Integral / truncated differential"),
    ("Centre prêt. Sélectionne une analyse à gauche.", "Center ready. Select an analysis on the left."),
    ("Les rapports sont enregistrés automatiquement dans REPORTS/CRYPTANALYSIS.", "Reports are saved automatically in REPORTS/CRYPTANALYSIS."),
    ("Démarrage :", "Starting:"),
    ("Différentielle : état", "Differential: state"),
    ("terminé", "completed"),
    ("Campagne démarrée :", "Campaign started:"),
    ("Démarrage analyse", "Starting analysis"),
    ("TERMINÉ —", "COMPLETED —"),
    ("échantillons", "samples"),
    ("Résultat ajouté à « Derniers résultats ».", "Result added to 'Latest Results'."),
    ("Analyse DIFFERENTIAL terminée — mesures enregistrées à", "DIFFERENTIAL analysis completed — measurements recorded at"),
    ("rapport sauvegardé", "report saved"),
    ("Afrique de l'Est", "East Africa"),
    ("Supports détectés :", "Detected drives:"),
    ("volume(s), dont", "volume(s), including"),
    ("amovible(s) signalé(s).", "removable flagged."),
    ("État : Opérationnel", "Status: Operational"),
    ("Tests :", "Tests:"),
    ("en cours", "running"),
    ("Moyenne :", "Average:"),
    ("Historique glissant", "Sliding history"),
    ("Interface GNX-P1600 v2.1 initialisée.", "GNX-P1600 v2.1 interface initialized."),
    ("Référence chargée dans le laboratoire.", "Reference engine loaded in laboratory."),
    ("Aucun résultat de cryptanalyse n'est présumé avant exécution.", "No cryptanalysis result is assumed prior to execution."),
    ("Sélectionner un fichier", "Select a file"),
]

class GNXTranslator:
    def __init__(self, root: tk.Misc) -> None:
        self.root = root
        self.lang = "fr"
        tr = self

        orig_init = getattr(tk.Toplevel, "_orig_init", tk.Toplevel.__init__); tk.Toplevel._orig_init = orig_init
        def patched_init(win, *a, **kw):
            orig_init(win, *a, **kw)
            for d in (30, 180, 500):
                win.after(d, lambda: tr.apply_to_tree(win) if win.winfo_exists() else None)
        tk.Toplevel.__init__ = patched_init

        for fn_name in ("showinfo", "showwarning", "showerror", "askyesno"):
            orig_fn = getattr(messagebox, fn_name)
            def wrap(fn):
                def inner(title=None, message=None, **opt):
                    if tr.lang == "en":
                        title = tr._tr(str(title or ""))
                        message = tr._tr(str(message or ""))
                    return fn(title, message, **opt)
                return inner
            setattr(messagebox, fn_name, wrap(orig_fn))

        orig_open = filedialog.askopenfilename
        def patched_open(*a, **opt):
            if tr.lang == "en" and "title" in opt:
                opt["title"] = tr._tr(str(opt["title"]))
            return orig_open(*a, **opt)
        filedialog.askopenfilename = patched_open

        orig_sv_set = getattr(tk.StringVar, "_orig_set", tk.StringVar.set); tk.StringVar._orig_set = orig_sv_set
        def patched_sv_set(sv_self, value):
            if tr.lang == "en" and isinstance(value, str):
                value = tr._tr(value)
            return orig_sv_set(sv_self, value)
        tk.StringVar.set = patched_sv_set

        orig_cfg = getattr(tk.Widget, "_orig_cfg", tk.Widget.configure); tk.Widget._orig_cfg = orig_cfg
        def patched_cfg(w_self, cnf=None, **kw):
            if tr.lang == "en":
                if isinstance(cnf, dict) and "text" in cnf and isinstance(cnf["text"], str):
                    cnf["text"] = tr._tr(cnf["text"])
                if "text" in kw and isinstance(kw["text"], str):
                    kw["text"] = tr._tr(kw["text"])
            return orig_cfg(w_self, cnf, **kw)
        tk.Widget.configure = patched_cfg; tk.Label.configure = patched_cfg; ttk.Label.configure = patched_cfg
        tk.Widget.config = patched_cfg

        orig_si = getattr(tk.Misc, "_orig_si", tk.Misc.__setitem__); tk.Misc._orig_si = orig_si; tk.Misc.__setitem__ = lambda w, k, v: orig_si(w, k, tr._tr(v) if (tr.lang == "en" and k == "text" and isinstance(v, str)) else v)
        orig_ic = getattr(tk.Canvas, "_orig_ic", tk.Canvas.itemconfigure); tk.Canvas._orig_ic = orig_ic; tk.Canvas.itemconfigure = lambda c, item, cnf=None, **kw: orig_ic(c, item, cnf, **{**kw, "text": tr._tr(kw["text"])} if (tr.lang == "en" and "text" in kw and isinstance(kw["text"], str)) else kw); tk.Canvas.itemconfig = tk.Canvas.itemconfigure
        self._loop()

    def _loop(self) -> None:
        if self.lang == "en":
            self.apply_to_tree(self.root); [v.set(self._tr(v.get())) for k in ("status_var","tests_var","progress_text_var") if hasattr(self.root, "_gnx_app") and hasattr(self.root._gnx_app, k) for v in [getattr(self.root._gnx_app, k)]]
        self.root.after(250, self._loop)

    def toggle(self, btn: tk.Button | None = None) -> None:
        import gnx.gnx_i18n as _m; _m.CURRENT_LANG = 'en' if self.lang == 'fr' else 'fr'
        global CURRENT_LANG; self.lang = "en" if self.lang == "fr" else "fr"; CURRENT_LANG = self.lang
        if btn:
            btn.configure(text="FR" if self.lang == "en" else "EN")
        self.apply_to_tree(self.root); [v.set(self._tr(v.get())) for k in ("status_var","tests_var","progress_text_var") if hasattr(self.root, "_gnx_app") and hasattr(self.root._gnx_app, k) for v in [getattr(self.root._gnx_app, k)]]

    def _tr(self, text: str) -> str:
        if self.lang == "en":
            text = (text.replace("GNX-01 | Communications Sécurisées (X25519 + AES-GCM-256)", "GNX-01 | Secure Communications (X25519 + AES-GCM-256)")
                        .replace("CANAL DE COMMUNICATIONS CHIFFRÉES GNX-01", "GNX-01 ENCRYPTED COMMUNICATIONS CHANNEL")
                        .replace("Échange de clés éphémères X25519 • Dérivation HKDF-gnx_hash • Chiffrement authentifié AES-256-GCM", "Ephemeral X25519 Key Exchange • HKDF-gnx_hash Derivation • Authenticated AES-256-GCM Encryption")
                        .replace("1. Identité locale du poste", "1. Local Node Identity")
                        .replace("Ma clé publique (à partager) :", "My public key (to share):")
                        .replace("Nouvelles clés", "New Keys")
                        .replace("Empreinte souveraine :", "Sovereign fingerprint:")
                        .replace("2. Chiffrer un message pour un destinataire", "2. Encrypt Message for Recipient")
                        .replace("Clé publique du destinataire :", "Recipient public key:")
                        .replace("Transmission confidentielle GABX TECHNOLOGY — Protocole GNX-01.", "Confidential transmission GABX TECHNOLOGY — Protocol GNX-01.")
                        .replace("🔒 Sceller & Chiffrer le paquet", "🔒 Seal & Encrypt Packet")
                        .replace("🔓 Vérifier & Déchiffrer le paquet", "🔓 Verify & Decrypt Packet")
                        .replace("Paquet vérifié & déchiffré", "Packet Verified & Decrypted"))
        else:
            text = (text.replace("GNX-01 | Secure Communications (X25519 + AES-GCM-256)", "GNX-01 | Communications Sécurisées (X25519 + AES-GCM-256)")
                        .replace("GNX-01 ENCRYPTED COMMUNICATIONS CHANNEL", "CANAL DE COMMUNICATIONS CHIFFRÉES GNX-01")
                        .replace("Ephemeral X25519 Key Exchange • HKDF-gnx_hash Derivation • Authenticated AES-256-GCM Encryption", "Échange de clés éphémères X25519 • Dérivation HKDF-gnx_hash • Chiffrement authentifié AES-256-GCM")
                        .replace("1. Local Node Identity", "1. Identité locale du poste")
                        .replace("My public key (to share):", "Ma clé publique (à partager) :")
                        .replace("New Keys", "Nouvelles clés")
                        .replace("Sovereign fingerprint:", "Empreinte souveraine :")
                        .replace("2. Encrypt Message for Recipient", "2. Chiffrer un message pour un destinataire")
                        .replace("Recipient public key:", "Clé publique du destinataire :")
                        .replace("Confidential transmission GABX TECHNOLOGY — Protocol GNX-01.", "Transmission confidentielle GABX TECHNOLOGY — Protocole GNX-01.")
                        .replace("🔒 Seal & Encrypt Packet", "🔒 Sceller & Chiffrer le paquet")
                        .replace("🔓 Verify & Decrypt Packet", "🔓 Vérifier & Déchiffrer le paquet")
                        .replace("Packet Verified & Decrypted", "Paquet vérifié & déchiffré"))
        if self.lang == "en":
            text = (text.replace("GNX-01 | Registre Blockchain d'Intégrité (gnx_hash)", "GNX-01 | Blockchain Integrity Ledger (gnx_hash)")
                        .replace("COUCHE BLOCKCHAIN & REGISTRE D'INTÉGRITÉ GNX-01", "GNX-01 BLOCKCHAIN LAYER & INTEGRITY LEDGER")
                        .replace("Chaînage cryptographique immuable des empreintes gnx_hash et horodatage souverain", "Immutable cryptographic chaining of gnx_hash digests and sovereign timestamping")
                        .replace("STATUT DE LA CHAÎNE :", "CHAIN STATUS:")
                        .replace("BLOC #", "BLOCK #")
                        .replace("Fichier     :", "File        :")
                        .replace("Opérateur :", "Operator :")
                        .replace("Précédent   :", "Previous    :")
                        .replace("Hash Bloc   :", "Block Hash  :")
                        .replace("⛓ Ancrer la preuve d'un fichier", "⛓ Anchor File Proof")
                        .replace("✓ Vérifier toute la chaîne", "✓ Verify Entire Chain")
                        .replace("Audit d'intégrité réussi", "Integrity Audit Passed"))
        else:
            text = (text.replace("GNX-01 | Blockchain Integrity Ledger (gnx_hash)", "GNX-01 | Registre Blockchain d'Intégrité (gnx_hash)")
                        .replace("GNX-01 BLOCKCHAIN LAYER & INTEGRITY LEDGER", "COUCHE BLOCKCHAIN & REGISTRE D'INTÉGRITÉ GNX-01")
                        .replace("Immutable cryptographic chaining of gnx_hash digests and sovereign timestamping", "Chaînage cryptographique immuable des empreintes gnx_hash et horodatage souverain")
                        .replace("CHAIN STATUS:", "STATUT DE LA CHAÎNE :")
                        .replace("BLOCK #", "BLOC #")
                        .replace("File        :", "Fichier     :")
                        .replace("Operator :", "Opérateur :")
                        .replace("Previous    :", "Précédent   :")
                        .replace("Block Hash  :", "Hash Bloc   :")
                        .replace("⛓ Anchor File Proof", "⛓ Ancrer la preuve d'un fichier")
                        .replace("✓ Verify Entire Chain", "✓ Vérifier toute la chaîne")
                        .replace("Integrity Audit Passed", "Audit d'intégrité réussi"))
        if self.lang == "en":
            text = (text.replace("Supports détectés :", "Detected drives:")
                        .replace("volume(s), dont", "volume(s), including")
                        .replace("amovible(s) signalé(s).", "removable flagged.")
                        .replace("Tests : 0 en cours", "Tests: 0 running")
                        .replace("en cours", "running")
                        .replace("En attente", "Idle")
                        .replace("CPU / RAM · charge système mesurée", "CPU / RAM · measured system load"))
        else:
            text = (text.replace("Detected drives:", "Supports détectés :")
                        .replace("volume(s), including", "volume(s), dont")
                        .replace("removable flagged.", "amovible(s) signalé(s).")
                        .replace("Tests: 0 running", "Tests : 0 en cours")
                        .replace("Idle", "En attente")
                        .replace("CPU / RAM · measured system load", "CPU / RAM · charge système mesurée"))
        t = text.strip()
        if not t:
            return text
        table = FR_TO_EN if self.lang == "en" else EN_TO_FR
        if t in table:
            return text.replace(t, table[t])
        out = text
        for fr_s, en_s in PARTIAL:
            out = out.replace(fr_s, en_s) if self.lang == "en" else out.replace(en_s, fr_s)
        if self.lang == "en":
            out = (out.replace("Supports détectés :", "Detected drives:")
                      .replace("volume(s), dont", "volume(s), including")
                      .replace("amovible(s) signalé(s).", "removable flagged.")
                      .replace("Tests : 0 en cours", "Tests: 0 running")
                      .replace("en cours", "running")
                      .replace("En attente", "Idle"))
        else:
            out = (out.replace("Detected drives:", "Supports détectés :")
                      .replace("volume(s), including", "volume(s), dont")
                      .replace("removable flagged.", "amovible(s) signalé(s).")
                      .replace("Tests: 0 running", "Tests : 0 en cours")
                      .replace("Idle", "En attente"))
        return out

    def apply_to_tree(self, w: tk.Misc) -> None:
        try:
            if isinstance(w, (tk.Tk, tk.Toplevel)) and w.title():
                nt = self._tr(w.title())
                if nt != w.title():
                    w.title(nt)
            if isinstance(w, ttk.Treeview):
                for c in w["columns"]:
                    cur = str(w.heading(c, "text"))
                    if self._tr(cur) != cur:
                        w.heading(c, text=self._tr(cur))
                for iid in w.get_children():
                    vals = list(w.item(iid, "values"))
                    nvals = [self._tr(str(v)) if isinstance(v, str) else v for v in vals]
                    if nvals != vals:
                        w.item(iid, values=nvals)
            elif isinstance(w, tk.Text):
                st = str(w.cget("state"))
                c = w.get("1.0", "end-1c")
                nt = self._tr(c)
                if nt != c:
                    w.configure(state="normal")
                    w.delete("1.0", "end")
                    w.insert("1.0", nt)
                    w.configure(state=st)
            elif isinstance(w, tk.Canvas):
                for i in w.find_all():
                    if w.type(i) == "text":
                        cur = w.itemcget(i, "text")
                        if self._tr(cur) != cur:
                            w.itemconfigure(i, text=self._tr(cur))
            elif "text" in w.keys():
                c = str(w.cget("text"))
                if c and c not in ("EN", "FR") and self._tr(c) != c:
                    w.configure(text=self._tr(c))
        except Exception:
            pass
        for ch in w.winfo_children():
            self.apply_to_tree(ch)


















