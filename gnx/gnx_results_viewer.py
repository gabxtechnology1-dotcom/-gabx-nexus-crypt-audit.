from __future__ import annotations
import os
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox
from gnx.gnx_blockchain import GNXIntegrityLedger

BG, CYAN, TEXT, GREEN = "#04101f", "#55eee4", "#eef6fc", "#35d9a5"
TEST_TO_FILE = {
    "Diffusion & avalanche": "avalanche_test.json", "Différentielle": "differential_test.json", "Differential": "differential_test.json",
    "Linéaire": "linear_test.json", "Linear": "linear_test.json", "Cryptanalyse algébrique": "algebraic_test.json",
    "Algebraic cryptanalysis": "algebraic_test.json", "Analyse des collisions": "collision_test.json", "Collision analysis": "collision_test.json",
    "Analyse des préimages": "preimage_test.json", "Preimage analysis": "preimage_test.json", "Analyse structurelle": "structural_test.json",
    "Structural analysis": "structural_test.json", "Cryptanalyse intégrale": "integral_test.json", "Integral cryptanalysis": "integral_test.json",
}

def _get_reports_dir() -> Path:
    d = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "GABX TECHNOLOGY" / "GABX NEXUS-CRYPT" / "REPORTS" / "CRYPTANALYSIS"
    return d if d.exists() else Path(__file__).resolve().parent.parent / "REPORTS" / "CRYPTANALYSIS"

def clear_all_results(app) -> None:
    is_en = getattr(getattr(app, "translator", None), "lang", "fr") == "en"
    if not messagebox.askyesno("Reset" if is_en else "Réinitialiser", "Clear all recorded results?" if is_en else "Effacer tous les résultats du tableau ?", parent=app.root):
        return
    if hasattr(app, "results_tree"):
        for item in app.results_tree.get_children():
            app.results_tree.delete(item)
    for f in _get_reports_dir().glob("*_test.json"):
        try: f.unlink()
        except Exception: pass

    def _reset_log_widgets(w):
        if isinstance(w, tk.Text):
            content = w.get("1.0", "end-1c")
            if "GNX-P1600" in content or "[GNX]" in content:
                st = str(w.cget("state"))
                w.configure(state="normal")
                w.delete("1.0", "end")
                msg = (
                    "[GNX] GNX-P1600 v2.1 interface initialized.\n"
                    "[GNX] Reference engine loaded in laboratory.\n"
                    "[GNX] No cryptanalysis result recorded — ready for a new campaign."
                    if is_en else
                    "[GNX] Interface GNX-P1600 v2.1 initialisée.\n"
                    "[GNX] Référence chargée dans le laboratoire.\n"
                    "[GNX] Aucun résultat enregistré — prêt pour une nouvelle campagne."
                )
                w.insert("1.0", msg)
                w.configure(state=st)
        for ch in w.winfo_children():
            _reset_log_widgets(ch)

    _reset_log_widgets(app.root)

def open_single_result_detail(parent: tk.Misc, values: tuple) -> None:
    name = str(values[0]) if values else "GNX-01"
    win = tk.Toplevel(parent); win.title(f"Détails — {name}"); win.geometry("640x420"); win.configure(bg=BG)
    txt = tk.Text(win, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9), wrap="word", padx=12, pady=12)
    txt.pack(fill="both", expand=True, padx=16, pady=12)
    fp = _get_reports_dir() / TEST_TO_FILE.get(name, "")
    txt.insert("1.0", fp.read_text(encoding="utf-8") if fp.is_file() else f"Test : {name}\nValeurs : {values}")
    txt.configure(state="disabled")
    tk.Button(win, text="Fermer", command=win.destroy, bg="#0b2947", fg=TEXT, padx=14, pady=6, relief="flat").pack(pady=(0, 12))

def open_all_results_verification(app) -> None:
    win = tk.Toplevel(app.root); win.title("Vérification & Audit des Résultats GNX-01"); win.geometry("740x460"); win.configure(bg=BG)
    tree = ttk.Treeview(win, columns=("test", "samples", "result", "details"), show="headings", height=10, style="GNX.Treeview")
    for c, l, w in [("test", "Test", 180), ("samples", "Échantillons", 105), ("result", "Résultat", 100), ("details", "Détails", 310)]:
        tree.heading(c, text=l); tree.column(c, width=w, anchor="w")
    tree.pack(fill="both", expand=True, padx=16, pady=12)
    if hasattr(app, "results_tree"):
        for iid in app.results_tree.get_children():
            tree.insert("", "end", values=app.results_tree.item(iid, "values"))
    tree.bind("<Double-1>", lambda _e: open_single_result_detail(win, tree.item(tree.focus(), "values")) if tree.focus() else None)
    _, msg = GNXIntegrityLedger().verify_chain()
    tk.Label(win, text=f"Blockchain : {msg}", bg=BG, fg=GREEN, font=("Segoe UI", 9, "bold")).pack(pady=4)
    tk.Button(win, text="Fermer", command=win.destroy, bg="#0b2947", fg=TEXT, padx=14, pady=6, relief="flat").pack(pady=(0, 12))

