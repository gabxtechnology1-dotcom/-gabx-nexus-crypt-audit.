from __future__ import annotations
import math
from collections import Counter
from pathlib import Path
import tkinter as tk
from tkinter import filedialog
from gnx.gnx_hash import gnx_hash

BG, CYAN, TEXT, MUTED, GREEN = "#04101f", "#55eee4", "#eef6fc", "#8faecb", "#35d9a5"

def shannon_entropy(data: bytes) -> float:
    if not data: return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

def open_file_security_audit(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX Security Lab | Audit d'Entropie & Intégrité de Fichier")
    win.geometry("680x440")
    win.configure(bg=BG)
    tk.Label(win, text="LABORATOIRE D'AUDIT DE SÉCURITÉ & ENTROPIE GNX-01", bg=BG, fg=CYAN, font=("Segoe UI", 11, "bold")).pack(pady=(12, 4))
    out = tk.Text(win, bg="#041222", fg=GREEN, relief="flat", font=("Consolas", 9.5), wrap="word", padx=12, pady=12)
    out.insert("1.0", "Sélectionnez un fichier pour mesurer son entropie et son empreinte gnx_hash.\n")
    out.pack(fill="both", expand=True, padx=16, pady=6)
    def inspect_file():
        p_str = filedialog.askopenfilename(parent=win, title="Sélectionner un fichier à auditer")
        if not p_str: return
        p = Path(p_str); raw = p.read_bytes(); ent = shannon_entropy(raw)
        verdict = "HAUTE ENTROPIE (Chiffrement fort détecté) ✓" if ent >= 7.85 else "ENTROPIE MOYENNE (Données structurées)"
        out.delete("1.0", "end")
        out.insert("1.0", f"FICHIER : {p.name}\nTAILLE  : {len(raw):,} octets\nENTROPIE: {ent:.5f} / 8.00000 bits/octet\nVERDICT : {verdict}\nHASH    : {gnx_hash(raw).hex()}")
    bar = tk.Frame(win, bg=BG); bar.pack(pady=10)
    tk.Button(bar, text="Auditer un fichier (Entropie & Hash)", command=inspect_file, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat").pack(side="left", padx=6)
    tk.Button(bar, text="Fermer", command=win.destroy, bg="#0b2947", fg=TEXT, padx=12, pady=6, relief="flat").pack(side="left", padx=6)
