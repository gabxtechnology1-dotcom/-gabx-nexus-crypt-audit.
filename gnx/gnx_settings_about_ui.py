from __future__ import annotations
import json, webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox

BG, CARD, CYAN, TEXT, MUTED, GREEN = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#8faecb", "#35d9a5"
CONFIG_FILE = Path("gnx_config.json")

def load_gnx_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "operator": "GABX-ADMIN",
        "samples": 6400,
        "secure_wipe": False,
        "export_dir": str(Path.cwd()),
    }

def open_settings_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("Configuration | GABX NEXUS-CRYPT GNX-01")
    win.geometry("660x460")
    win.configure(bg=BG)

    cfg = load_gnx_config()

    tk.Label(win, text="CONFIGURATION DU LABORATOIRE GNX-01", bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")).pack(pady=(14, 2))
    tk.Label(win, text="Paramètres opérationnels du moteur cryptographique et des audits", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 12))

    frm = tk.Frame(win, bg=CARD, padx=16, pady=14)
    frm.pack(fill="x", padx=18, pady=6)

    tk.Label(frm, text="Identifiant de l'opérateur (Signature Blockchain & Rapports) :", bg=CARD, fg=TEXT).pack(anchor="w")
    op_var = tk.StringVar(value=cfg.get("operator", "GABX-ADMIN"))
    tk.Entry(frm, textvariable=op_var, bg="#041222", fg=CYAN, insertbackground=CYAN, relief="flat", font=("Consolas", 10)).pack(fill="x", pady=(2, 10))

    tk.Label(frm, text="Nombre d'échantillons par défaut (Campagnes de cryptanalyse) :", bg=CARD, fg=TEXT).pack(anchor="w")
    samp_var = tk.StringVar(value=str(cfg.get("samples", 6400)))
    tk.Entry(frm, textvariable=samp_var, bg="#041222", fg=TEXT, insertbackground=CYAN, relief="flat", font=("Consolas", 10)).pack(fill="x", pady=(2, 10))

    tk.Label(frm, text="Dossier d'exportation des rapports PDF & JSON :", bg=CARD, fg=TEXT).pack(anchor="w")
    dir_row = tk.Frame(frm, bg=CARD)
    dir_row.pack(fill="x", pady=(2, 10))
    dir_var = tk.StringVar(value=cfg.get("export_dir", str(Path.cwd())))
    tk.Entry(dir_row, textvariable=dir_var, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9)).pack(side="left", fill="x", expand=True)

    def browse_dir():
        chosen = filedialog.askdirectory(parent=win)
        if chosen:
            dir_var.set(chosen)

    tk.Button(dir_row, text="Parcourir", command=browse_dir, bg="#0b2947", fg=CYAN, relief="flat", cursor="hand2").pack(side="left", padx=(8, 0))

    wipe_var = tk.BooleanVar(value=bool(cfg.get("secure_wipe", False)))
    tk.Checkbutton(
        frm,
        text="Activer l'effacement sécurisé (3 passes aléatoires) après chiffrement de fichier",
        variable=wipe_var,
        bg=CARD, fg=TEXT, selectcolor="#041222", activebackground=CARD, activeforeground=CYAN
    ).pack(anchor="w", pady=(4, 0))

    def save_cfg():
        try:
            new_cfg = {
                "operator": op_var.get().strip() or "GABX-ADMIN",
                "samples": max(256, int(samp_var.get().strip())),
                "secure_wipe": bool(wipe_var.get()),
                "export_dir": dir_var.get().strip() or str(Path.cwd()),
            }
            CONFIG_FILE.write_text(json.dumps(new_cfg, indent=2, ensure_ascii=False), encoding="utf-8")
            messagebox.showinfo("Configuration enregistrée", "Les paramètres de GNX-01 ont été sauvegardés avec succès ✓", parent=win)
        except Exception as exc:
            messagebox.showerror("Erreur Configuration", str(exc), parent=win)

    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=14)
    tk.Button(bar, text="💾 Enregistrer les paramètres", command=save_cfg, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=14, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)
    tk.Button(bar, text="Fermer", command=win.destroy, bg="#0b2947", fg=TEXT, font=("Segoe UI", 9), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)

def open_about_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("À propos | GABX NEXUS-CRYPT GNX-01")
    win.geometry("710x520")
    win.configure(bg=BG)

    tk.Label(win, text="GABX NEXUS-CRYPT GNX-01", bg=BG, fg=CYAN, font=("Segoe UI", 15, "bold")).pack(pady=(16, 2))
    tk.Label(win, text="Version 0.11.6 • Laboratoire d'Ingénierie Cryptographique & Sécurité Numérique", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 12))

    info_box = tk.Frame(win, bg=CARD, padx=18, pady=14)
    info_box.pack(fill="both", expand=True, padx=18, pady=6)

    specs = [
        ("Développeur :", "GABX TECHNOLOGY — Innovation Beyond Limits"),
        ("Partenaire :", "A.I.D.H — Action Intégrale pour le Développement Humain"),
        ("Architecture Centrale :", "GNX-P1600 v2.1 (État 1 600 bits, 25 mots × 64 bits, 16 tours)"),
        ("Chiffrement & Intégrité :", "GNX-AEAD-256 (AES-256-GCM + Scrypt KDF + GNX-HASH)"),
        ("Communications Sécurisées :", "Échange éphémère X25519 ECDH + HKDF-SHA256"),
        ("Traçabilité & Preuves :", "Couche Blockchain locale immuable chaînée par gnx_hash"),
        ("Statut du Projet :", "Prototype avancé en phase de validation cryptographique indépendante"),
        ("Copyright :", "© 2026 GABX TECHNOLOGY & A.I.D.H. Tous droits réservés."),
    ]
    for k, v in specs:
        r = tk.Frame(info_box, bg=CARD)
        r.pack(fill="x", pady=4)
        tk.Label(r, text=k, bg=CARD, fg=CYAN, font=("Segoe UI", 9, "bold"), width=26, anchor="w").pack(side="left")
        tk.Label(r, text=v, bg=CARD, fg=TEXT, font=("Segoe UI", 9), anchor="w").pack(side="left", fill="x", expand=True)

    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=14)
    tk.Button(bar, text="🌐 Visiter le site officiel GABX TECHNOLOGY", command=lambda: webbrowser.open("https://gabxtechnology.netlify.app/"), bg="#0b2947", fg=GREEN, font=("Segoe UI", 9, "bold"), padx=14, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)
    tk.Button(bar, text="Fermer", command=win.destroy, bg="#0b2947", fg=TEXT, font=("Segoe UI", 9), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)


