from __future__ import annotations
from gnx.gnx_security_audit_ui import open_file_security_audit
from gnx.gnx_security_lab_ui import _run_simulation as _gnx_ext_sim
#!/usr/bin/env python3
"""GABX NEXUS-CRYPT GNX-01 v0.11.6 — interface graphique Tkinter.

L'interface utilise exactement le conteneur GNXUSB01 de la v0.5.
Les phrases secrètes ne sont jamais sauvegardées ni ajoutées à l'historique.
"""

import ctypes
import json
import os
import queue
import secrets
import shutil
import string
import sys
import threading
import traceback
import tempfile
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


def _ensure_console_streams() -> None:
    """Provide valid stdout/stderr handles for GUI launches without a console."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        invalid = stream is None
        if not invalid:
            try:
                descriptor = stream.fileno()
                os.fstat(descriptor)
            except (AttributeError, OSError, ValueError):
                invalid = True
        if invalid:
            try:
                replacement = open(os.devnull, "w", encoding="utf-8", errors="replace")
            except OSError:
                replacement = None
            setattr(sys, stream_name, replacement)


_ensure_console_streams()

from gnx_usb import (
    APP_NAME,
    VERSION,
    GNXError,
    default_decrypted_path,
    default_encrypted_path,
    decrypt_file,
    encrypt_file,
    hash_file_experimental,
    verify_file,
)
from gnx_security_audit import run_security_audit, format_report
from cryptanalysis.service import ANALYSES

BG = "#081321"
PANEL = "#101f31"
PANEL_ALT = "#14273b"
BORDER = "#263b52"
TEXT = "#e8f0f8"
MUTED = "#9fb0c4"
CYAN = "#22d3ee"
GREEN = "#39d98a"
RED = "#ff647c"
AMBER = "#f6c96b"

HISTORY_DIR = Path.home() / ".gabx_nexus_crypt"
HISTORY_FILE = HISTORY_DIR / "history.json"
HISTORY_LIMIT = 80


def format_bytes(value: int) -> str:
    amount = float(max(0, value))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if amount < 1024 or unit == "TiB":
            return f"{amount:,.0f} {unit}" if unit == "B" else f"{amount:,.2f} {unit}"
        amount /= 1024
    return f"{amount:.2f} TiB"


def generate_passphrase(length: int = 24) -> str:
    """Génère une phrase aléatoire via le générateur cryptographique du système."""
    alphabet = string.ascii_letters + string.digits + "!@#$%*-_=+?"
    # Garantit au moins une minuscule, majuscule, chiffre et symbole.
    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%*-_=+?"),
    ]
    required.extend(secrets.choice(alphabet) for _ in range(max(0, length - len(required))))
    shuffled = list(required)
    secrets.SystemRandom().shuffle(shuffled)
    return "".join(shuffled)


def _windows_volume_label(root: str) -> tuple[str, str]:
    label_buf = ctypes.create_unicode_buffer(261)
    fs_buf = ctypes.create_unicode_buffer(261)
    serial = ctypes.c_ulong()
    max_component = ctypes.c_ulong()
    flags = ctypes.c_ulong()
    try:
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), label_buf, len(label_buf),
            ctypes.byref(serial), ctypes.byref(max_component), ctypes.byref(flags),
            fs_buf, len(fs_buf),
        )
        if ok:
            return (label_buf.value or "Sans étiquette", fs_buf.value or "Inconnu")
    except Exception:
        pass
    return ("Étiquette indisponible", "Inconnu")


def detect_storage_volumes() -> list[dict[str, object]]:
    """Liste les volumes visibles et identifie les supports signalés amovibles."""
    volumes: list[dict[str, object]] = []
    if os.name == "nt":
        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            for index in range(26):
                if not (mask & (1 << index)):
                    continue
                letter = chr(ord("A") + index)
                root = f"{letter}:\\"
                drive_type = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
                # 2 = removable, 3 = fixed, 4 = network. Keep removable and fixed volumes.
                if drive_type not in (2, 3):
                    continue
                try:
                    usage = shutil.disk_usage(root)
                except OSError:
                    continue
                label, filesystem = _windows_volume_label(root)
                kind = "Amovible" if drive_type == 2 else "Disque fixe"
                volumes.append({
                    "root": root,
                    "label": label,
                    "filesystem": filesystem,
                    "kind": kind,
                    "total": usage.total,
                    "used": usage.used,
                    "free": usage.free,
                    "priority": 0 if drive_type == 2 else 1,
                })
        except Exception:
            return []
    else:
        candidates: set[Path] = set()
        home = Path.home()
        for base in (Path("/media") / home.name, Path("/run/media") / home.name,
                     Path("/mnt"), Path("/Volumes")):
            if base.exists() and base.is_dir():
                try:
                    candidates.update(child for child in base.iterdir()
                                      if child.is_dir() and child.is_mount()
                                      and not (base == Path("/mnt") and len(child.name) == 1))
                except OSError:
                    pass
        for mount in sorted(candidates, key=lambda p: str(p)):
            try:
                usage = shutil.disk_usage(mount)
            except OSError:
                continue
            volumes.append({
                "root": str(mount),
                "label": mount.name,
                "filesystem": "Non détecté",
                "kind": "Point de montage amovible potentiel",
                "total": usage.total,
                "used": usage.used,
                "free": usage.free,
                "priority": 0,
            })
    volumes.sort(key=lambda item: (int(item["priority"]), str(item["root"])))
    return volumes


class SecretDialog(tk.Toplevel):
    def __init__(self, parent: tk.Misc, title: str, confirm: bool):
        super().__init__(parent)
        self.parent = parent
        self.confirm = confirm
        self.value: str | None = None
        self.title(title)
        self.configure(bg=BG)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        outer = tk.Frame(self, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        outer.pack(fill="both", expand=True, padx=14, pady=14)
        tk.Label(outer, text="PHRASE SECRÈTE", bg=PANEL, fg=CYAN,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=18, pady=(16, 6))
        tk.Label(outer, text="12 caractères minimum ; 16 ou plus recommandés.",
                 bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", padx=18, pady=(0, 10))

        self.secret_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.show_var = tk.BooleanVar(value=False)
        self.secret_entry = tk.Entry(outer, textvariable=self.secret_var, show="•",
                                     bg="#07111e", fg=TEXT, insertbackground=TEXT,
                                     relief="flat", font=("Consolas", 11), width=42)
        self.secret_entry.pack(fill="x", padx=18, ipady=9)
        if confirm:
            tk.Label(outer, text="Confirmer la phrase secrète", bg=PANEL, fg=MUTED,
                     font=("Segoe UI", 9)).pack(anchor="w", padx=18, pady=(12, 5))
            self.confirm_entry = tk.Entry(outer, textvariable=self.confirm_var, show="•",
                                          bg="#07111e", fg=TEXT, insertbackground=TEXT,
                                          relief="flat", font=("Consolas", 11), width=42)
            self.confirm_entry.pack(fill="x", padx=18, ipady=9)
        else:
            self.confirm_entry = None

        opts = tk.Frame(outer, bg=PANEL)
        opts.pack(fill="x", padx=18, pady=(12, 4))
        tk.Checkbutton(opts, text="Afficher", variable=self.show_var,
                       command=self._toggle_show, bg=PANEL, fg=MUTED,
                       selectcolor=PANEL_ALT, activebackground=PANEL,
                       activeforeground=TEXT).pack(side="left")
        tk.Button(opts, text="Générer une phrase aléatoire", command=self._generate,
                  bg=PANEL_ALT, fg=CYAN, activebackground=BORDER, activeforeground=TEXT,
                  relief="flat", padx=10, pady=7, cursor="hand2").pack(side="right")

        tk.Label(outer, text="GNX-01 ne mémorise ni ne journalise cette phrase. Conserve-la hors de la clé USB.",
                 bg=PANEL, fg=AMBER, wraplength=390, justify="left",
                 font=("Segoe UI", 8)).pack(anchor="w", padx=18, pady=(10, 12))

        buttons = tk.Frame(outer, bg=PANEL)
        buttons.pack(fill="x", padx=18, pady=(0, 16))
        tk.Button(buttons, text="Annuler", command=self._cancel, bg="#29394a", fg=TEXT,
                  activebackground=BORDER, relief="flat", padx=16, pady=2).pack(side="right")
        tk.Button(buttons, text="Valider", command=self._accept, bg=CYAN, fg="#04111c",
                  activebackground="#67e8f9", relief="flat", padx=20, pady=2,
                  font=("Segoe UI", 9, "bold")).pack(side="right", padx=(0, 8))

        self.bind("<Return>", lambda _event: self._accept())
        self.bind("<Escape>", lambda _event: self._cancel())
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.update_idletasks()
        x = parent.winfo_rootx() + max(20, (parent.winfo_width() - self.winfo_width()) // 2)
        y = parent.winfo_rooty() + max(20, (parent.winfo_height() - self.winfo_height()) // 2)
        self.geometry(f"+{x}+{y}")
        self.secret_entry.focus_set()
        self.wait_window(self)

    def _toggle_show(self) -> None:
        show = "" if self.show_var.get() else "•"
        self.secret_entry.configure(show=show)
        if self.confirm_entry is not None:
            self.confirm_entry.configure(show=show)

    def _generate(self) -> None:
        generated = generate_passphrase(24)
        self.secret_var.set(generated)
        if self.confirm:
            self.confirm_var.set(generated)
        self.show_var.set(True)
        self._toggle_show()
        self.secret_entry.icursor("end")

    def _accept(self) -> None:
        value = self.secret_var.get()
        if not value:
            messagebox.showwarning("Phrase manquante", "Saisis une phrase secrète.", parent=self)
            return
        if self.confirm and value != self.confirm_var.get():
            messagebox.showerror("Confirmation incorrecte", "Les deux phrases ne correspondent pas.", parent=self)
            return
        if self.confirm and len(value) < 12:
            messagebox.showwarning("Phrase trop courte", "La phrase doit contenir au moins 12 caractères.", parent=self)
            return
        self.value = value
        self.destroy()

    def _cancel(self) -> None:
        self.value = None
        self.destroy()


class GNXApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_NAME} — v{VERSION}")
        self.root.configure(bg=BG)
        self.root.geometry("1160x760")
        self.root.minsize(940, 650)
        self.root.option_add("*Font", "{Segoe UI} 9")
        self.busy = False
        self.events: queue.Queue[tuple] = queue.Queue()
        self.history_var = tk.BooleanVar(value=False)
        self.source_var = tk.StringVar()
        self.destination_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Prêt — sélectionne un fichier ou un support USB.")
        self.progress_text_var = tk.StringVar(value="En attente")
        self.volume_var = tk.StringVar()
        self.volume_detail_var = tk.StringVar(value="Aucun support sélectionné")
        self.current_volumes: list[dict[str, object]] = []
        self._setup_style()
        self._build_ui()
        self.refresh_volumes()
        self.refresh_history()
        self.root.after(120, self._poll_events)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("GNX.Horizontal.TProgressbar", troughcolor="#07111e", background=CYAN,
                        bordercolor=BORDER, lightcolor=CYAN, darkcolor=CYAN)
        style.configure("GNX.Treeview", background="#0a1726", fieldbackground="#0a1726",
                        foreground=TEXT, rowheight=25, borderwidth=0, font=("Segoe UI", 8))
        style.configure("GNX.Treeview.Heading", background=PANEL_ALT, foreground=CYAN,
                        relief="flat", font=("Segoe UI", 8, "bold"))
        style.map("GNX.Treeview", background=[("selected", "#16465a")], foreground=[("selected", TEXT)])
        style.configure("GNX.TCombobox", fieldbackground="#07111e", background=PANEL_ALT,
                        foreground=TEXT, selectforeground=TEXT, selectbackground="#07111e",
                        arrowcolor=CYAN, bordercolor=BORDER, lightcolor=BORDER,
                        darkcolor=BORDER, padding=5)
        style.map("GNX.TCombobox",
                  fieldbackground=[("readonly", "#07111e"), ("!disabled", "#07111e")],
                  foreground=[("readonly", TEXT), ("!disabled", TEXT)],
                  selectbackground=[("readonly", "#07111e")],
                  selectforeground=[("readonly", TEXT)],
                  background=[("readonly", PANEL_ALT)])

    def _card(self, parent: tk.Misc, title: str, subtitle: str | None = None) -> tk.Frame:
        card = tk.Frame(parent, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        header = tk.Frame(card, bg=PANEL)
        header.pack(fill="x", padx=15, pady=(12, 6))
        tk.Label(header, text=title.upper(), bg=PANEL, fg=CYAN,
                 font=("Segoe UI", 9, "bold")).pack(anchor="w")
        if subtitle:
            tk.Label(header, text=subtitle, bg=PANEL, fg=MUTED,
                     font=("Segoe UI", 8)).pack(anchor="w", pady=(3, 0))
        return card

    def _build_ui(self) -> None:
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=1)
        header = tk.Frame(self.root, bg=BG)
        header.grid(row=0, column=0, sticky="ew", padx=22, pady=(18, 12))
        badge = tk.Frame(header, bg="#0d3040", width=58, height=58,
                         highlightbackground="#1c6478", highlightthickness=1)
        badge.pack(side="left")
        badge.pack_propagate(False)
        tk.Label(badge, text="GNX", bg="#0d3040", fg=CYAN,
                 font=("Segoe UI", 15, "bold")).pack(expand=True)
        title_box = tk.Frame(header, bg=BG)
        title_box.pack(side="left", padx=14)
        tk.Label(title_box, text="GABX NEXUS-CRYPT", bg=BG, fg=TEXT,
                 font=("Segoe UI", 19, "bold")).pack(anchor="w")
        tk.Label(title_box, text="GNX-01  |  SOFTWARE USB  |  VERSION 0.6.0",
                 bg=BG, fg=MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(2, 0))
        right = tk.Frame(header, bg=BG)
        right.pack(side="right", anchor="e")
        tk.Label(right, text="PROTOTYPE LOGICIEL", bg="#172b28", fg=GREEN,
                 padx=11, pady=6, font=("Segoe UI", 8, "bold")).pack(anchor="e")
        tk.Label(right, text="AES-256-GCM  •  Scrypt  •  GNX-HASH expérimental",
                 bg=BG, fg=MUTED, font=("Segoe UI", 8)).pack(anchor="e", pady=(7, 0))
        tk.Button(right, text="GNX CRYPTANALYSIS CENTER", command=self.open_cryptanalysis_center,
                  bg="#123849", fg=CYAN, activebackground="#20566a", activeforeground=TEXT,
                  relief="flat", cursor="hand2", font=("Segoe UI", 9, "bold"),
                  padx=14, pady=2).pack(anchor="e", pady=(10, 0))

        body = tk.Frame(self.root, bg=BG)
        body.grid(row=1, column=0, sticky="nsew", padx=22, pady=(0, 12))
        body.grid_columnconfigure(0, weight=7, uniform="cols")
        body.grid_columnconfigure(1, weight=4, uniform="cols")
        body.grid_rowconfigure(0, weight=1)
        left = tk.Frame(body, bg=BG)
        right_col = tk.Frame(body, bg=BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 9))
        right_col.grid(row=0, column=1, sticky="nsew", padx=(9, 0))

        files = self._card(left, "Fichiers", "Sélectionne le fichier source et, au besoin, la destination.")
        files.pack(fill="x", pady=(0, 12))
        self._path_row(files, "SOURCE", self.source_var, self._browse_source, 0)
        self._path_row(files, "DESTINATION", self.destination_var, self._browse_destination, 1,
                       hint="Laisser vide pour utiliser le nom de destination automatique.")

        actions = self._card(left, "Opérations", "Les données sont traitées par blocs ; les fichiers sources ne sont pas supprimés.")
        actions.pack(fill="x", pady=(0, 12))
        grid = tk.Frame(actions, bg=PANEL)
        grid.pack(fill="x", padx=14, pady=(4, 12))
        for col in range(2):
            grid.grid_columnconfigure(col, weight=1, uniform="actions")
        self.action_buttons: list[tk.Button] = []
        self._action_button(grid, "01  CHIFFRER", "AES-256-GCM", self.run_encrypt, CYAN, 0, 0)
        self._action_button(grid, "02  DÉCHIFFRER", "Restaurer le fichier", self.run_decrypt, GREEN, 0, 1)
        self._action_button(grid, "03  VÉRIFIER", "Authenticité et intégrité", self.run_verify, "#8bb7ff", 1, 0)
        self._action_button(grid, "04  GNX-HASH", "1024 bits • expérimental", self.run_hash, AMBER, 1, 1)

        audit_card = self._card(left, "GNX Security Audit",
                                "Contrôles fonctionnels des composants réellement utilisés par GNX-01 v0.6.")
        audit_card.pack(fill="x", pady=(0, 12))
        audit_box = tk.Frame(audit_card, bg=PANEL)
        audit_box.pack(fill="x", padx=14, pady=(0, 12))
        self.audit_button = tk.Button(
            audit_box, text="LANCER L'AUDIT COMPLET", command=self.run_security_audit,
            bg="#173c4b", fg=CYAN, activebackground="#20566a", activeforeground=TEXT,
            disabledforeground="#63768a", relief="flat", cursor="hand2",
            font=("Segoe UI", 9, "bold"), padx=12, pady=10
        )
        self.audit_button.pack(fill="x")
        tk.Label(
            audit_box,
            text="Tests temporaires AES-256-GCM / Scrypt et diagnostics GNX-HASH. "
                 "Le rapport distingue les contrôles fonctionnels de la sécurité non démontrée.",
            bg=PANEL, fg=MUTED, wraplength=590, justify="left",
            font=("Segoe UI", 8)
        ).pack(anchor="w", pady=(7, 0))

        progress = self._card(left, "Progression", "État de l'opération en cours.")
        progress.pack(fill="x", pady=(0, 12))
        pbox = tk.Frame(progress, bg=PANEL)
        pbox.pack(fill="x", padx=15, pady=(0, 13))
        self.progress_bar = ttk.Progressbar(pbox, style="GNX.Horizontal.TProgressbar",
                                            mode="determinate", maximum=100)
        self.progress_bar.pack(fill="x", pady=(0, 7))
        tk.Label(pbox, textvariable=self.progress_text_var, bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 8)).pack(anchor="w")

        notice = tk.Frame(left, bg="#142432", highlightbackground="#304b60", highlightthickness=1)
        notice.pack(fill="x")
        tk.Label(notice, text="SÉCURITÉ", bg="#142432", fg=AMBER,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=14, pady=(9, 3))
        tk.Label(notice,
                 text="Les phrases secrètes ne sont pas enregistrées. Conserve-les séparément. GNX-HASH est expérimental et n'est jamais utilisé pour chiffrer ou dériver les clés.",
                 bg="#142432", fg=MUTED, wraplength=590, justify="left",
                 font=("Segoe UI", 8)).pack(anchor="w", padx=14, pady=(0, 10))

        storage = self._card(right_col, "Support USB", "Détection des volumes disponibles.")
        storage.pack(fill="x", pady=(0, 12))
        sbox = tk.Frame(storage, bg=PANEL)
        sbox.pack(fill="x", padx=14, pady=(0, 13))
        self.volume_combo = ttk.Combobox(sbox, textvariable=self.volume_var,
                                         style="GNX.TCombobox", state="readonly")
        self.volume_combo.pack(fill="x", pady=(0, 8))
        self.volume_combo.bind("<<ComboboxSelected>>", self._on_volume_selected)
        tk.Button(sbox, text="Actualiser les supports", command=self.refresh_volumes,
                  bg=PANEL_ALT, fg=CYAN, activebackground=BORDER, activeforeground=TEXT,
                  relief="flat", cursor="hand2", pady=6).pack(fill="x")
        self.storage_details = tk.Label(sbox, textvariable=self.volume_detail_var,
                                        bg=PANEL, fg=MUTED, justify="left", anchor="w",
                                        wraplength=310, font=("Segoe UI", 8))
        self.storage_details.pack(fill="x", pady=(9, 0))

        keycard = self._card(right_col, "Gestion des phrases secrètes", "Génération cryptographique ; aucune sauvegarde automatique.")
        keycard.pack(fill="x", pady=(0, 12))
        tk.Label(keycard,
                 text="Pendant le chiffrement, tu peux générer une phrase aléatoire de 24 caractères. GNX-01 ne stocke jamais la phrase ni la clé dérivée.",
                 bg=PANEL, fg=MUTED, wraplength=310, justify="left",
                 font=("Segoe UI", 8)).pack(anchor="w", padx=14, pady=(0, 8))
        tk.Label(keycard, text="Utilise une phrase unique et conserve-la hors de la clé USB.",
                 bg=PANEL, fg=AMBER, wraplength=310, justify="left",
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=14, pady=(0, 12))

        history = self._card(right_col, "Historique", "Métadonnées locales uniquement ; aucun secret ni contenu de fichier.")
        history.pack(fill="both", expand=True)
        htop = tk.Frame(history, bg=PANEL)
        htop.pack(fill="x", padx=12, pady=(0, 5))
        tk.Checkbutton(htop, text="Enregistrer l'historique", variable=self.history_var,
                       bg=PANEL, fg=MUTED, selectcolor=PANEL_ALT, activebackground=PANEL,
                       activeforeground=TEXT, font=("Segoe UI", 8)).pack(side="left")
        tk.Button(htop, text="Effacer", command=self.clear_history, bg=PANEL_ALT, fg=RED,
                  activebackground=BORDER, activeforeground=TEXT, relief="flat",
                  font=("Segoe UI", 8), padx=8, pady=4).pack(side="right")
        treebox = tk.Frame(history, bg=PANEL)
        treebox.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.history_tree = ttk.Treeview(treebox, style="GNX.Treeview", columns=("date", "action", "file"),
                                         show="headings", height=7)
        self.history_tree.heading("date", text="DATE")
        self.history_tree.heading("action", text="ACTION")
        self.history_tree.heading("file", text="FICHIER")
        self.history_tree.column("date", width=98, stretch=False)
        self.history_tree.column("action", width=72, stretch=False)
        self.history_tree.column("file", width=140, stretch=True)
        self.history_tree.pack(fill="both", expand=True)

        footer = tk.Frame(self.root, bg="#050c15")
        footer.grid(row=2, column=0, sticky="ew")
        tk.Label(footer, text="●", bg="#050c15", fg=GREEN,
                 font=("Segoe UI", 9, "bold")).pack(side="left", padx=(22, 7), pady=9)
        tk.Label(footer, textvariable=self.status_var, bg="#050c15", fg=MUTED,
                 font=("Segoe UI", 8)).pack(side="left", pady=9)
        tk.Label(footer, text="GABX TECHNOLOGY", bg="#050c15", fg="#59728c",
                 font=("Segoe UI", 8, "bold")).pack(side="right", padx=22, pady=9)

    def _path_row(self, parent: tk.Misc, label: str, variable: tk.StringVar,
                  command, row: int, hint: str | None = None) -> None:
        wrap = tk.Frame(parent, bg=PANEL)
        wrap.pack(fill="x", padx=15, pady=(3, 7 if row == 0 else 12))
        tk.Label(wrap, text=label, bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(0, 4))
        line = tk.Frame(wrap, bg=PANEL)
        line.pack(fill="x")
        entry = tk.Entry(line, textvariable=variable, bg="#07111e", fg=TEXT,
                         insertbackground=TEXT, relief="flat", font=("Segoe UI", 9))
        entry.pack(side="left", fill="x", expand=True, ipady=2)
        tk.Button(line, text="Parcourir", command=command, bg=PANEL_ALT, fg=CYAN,
                  activebackground=BORDER, activeforeground=TEXT, relief="flat",
                  padx=12, pady=6, cursor="hand2").pack(side="left", padx=(8, 0))
        if hint:
            tk.Label(wrap, text=hint, bg=PANEL, fg="#7890a8",
                     font=("Segoe UI", 7)).pack(anchor="w", pady=(4, 0))

    def _action_button(self, parent: tk.Misc, title: str, subtitle: str, command,
                       accent: str, row: int, col: int) -> None:
        btn = tk.Button(parent, text=f"{title}\n{subtitle}", command=command,
                        bg=PANEL_ALT, fg=TEXT, activebackground="#1b344b",
                        activeforeground=TEXT, disabledforeground="#63768a",
                        relief="flat", cursor="hand2", anchor="w", justify="left",
                        padx=14, pady=12, font=("Segoe UI", 9, "bold"),
                        highlightthickness=0, bd=0)
        btn.grid(row=row, column=col, sticky="ew", padx=5, pady=5)
        btn.bind("<Enter>", lambda _e, b=btn: b.configure(bg="#1b344b") if str(b["state"]) != "disabled" else None)
        btn.bind("<Leave>", lambda _e, b=btn: b.configure(bg=PANEL_ALT) if str(b["state"]) != "disabled" else None)
        self.action_buttons.append(btn)

    def _browse_source(self) -> None:
        path = filedialog.askopenfilename(parent=self.root, title="Sélectionner un fichier")
        if path:
            self.source_var.set(path)
            self.destination_var.set("")
            self.status_var.set(f"Fichier sélectionné : {Path(path).name}")

    def _browse_destination(self) -> None:
        source = Path(self.source_var.get().strip().strip('"')) if self.source_var.get().strip() else None
        if source and source.name.lower().endswith(".gnxenc"):
            initial = default_decrypted_path(source)
        elif source:
            initial = default_encrypted_path(source)
        else:
            initial = Path.home() / "fichier_gnx"
        path = filedialog.asksaveasfilename(parent=self.root, title="Choisir la destination",
                                            initialdir=str(initial.parent), initialfile=initial.name)
        if path:
            self.destination_var.set(path)

    def _get_source(self) -> Path | None:
        raw = self.source_var.get().strip().strip('"')
        if not raw:
            messagebox.showwarning("Fichier manquant", "Sélectionne d'abord un fichier source.", parent=self.root)
            return None
        path = Path(raw).expanduser()
        if not path.is_file():
            messagebox.showerror("Fichier introuvable", f"Le fichier n'existe pas :\n{path}", parent=self.root)
            return None
        return path

    def _get_destination(self, source: Path, action: str) -> Path:
        raw = self.destination_var.get().strip().strip('"')
        if raw:
            return Path(raw).expanduser()
        return default_encrypted_path(source) if action == "Chiffrer" else default_decrypted_path(source)

    def _ask_secret(self, title: str, confirm: bool) -> str | None:
        dialog = SecretDialog(self.root, title, confirm)
        return dialog.value

    def run_encrypt(self) -> None:
        if self.busy:
            return
        src = self._get_source()
        if src is None:
            return
        dst = self._get_destination(src, "Chiffrer")
        secret = self._ask_secret("Chiffrer — phrase secrète", True)
        if secret is None:
            return
        self._launch_operation("Chiffrement", src, dst, secret,
                               lambda cb: encrypt_file(src, dst, secret, cb),
                               result_label="Fichier chiffré")

    def run_decrypt(self) -> None:
        if self.busy:
            return
        src = self._get_source()
        if src is None:
            return
        dst = self._get_destination(src, "Déchiffrer")
        secret = self._ask_secret("Déchiffrer — phrase secrète", False)
        if secret is None:
            return
        self._launch_operation("Déchiffrement", src, dst, secret,
                               lambda cb: decrypt_file(src, dst, secret, cb),
                               result_label="Fichier déchiffré")

    def run_verify(self) -> None:
        if self.busy:
            return
        src = self._get_source()
        if src is None:
            return
        secret = self._ask_secret("Vérifier — phrase secrète", False)
        if secret is None:
            return
        self._launch_operation("Vérification", src, None, secret,
                               lambda cb: verify_file(src, secret, cb),
                               result_label="Intégrité validée")

    def run_hash(self) -> None:
        if self.busy:
            return
        src = self._get_source()
        if src is None:
            return
        if not messagebox.askokcancel(
            "GNX-HASH expérimental",
            "GNX-HASH v0.1 est expérimental et non audité. Il ne protège pas les fichiers et ne doit pas être utilisé comme preuve de sécurité.\n\nContinuer le calcul ?",
            parent=self.root,
        ):
            return
        self._launch_operation("GNX-HASH", src, None, None,
                               lambda _cb: hash_file_experimental(src),
                               result_label="Empreinte GNX-HASH")

    def _launch_operation(self, action: str, source: Path, destination: Path | None,
                          secret: str | None, operation, result_label: str) -> None:
        if destination is not None and destination.exists():
            messagebox.showerror("Destination déjà existante",
                                 f"Le logiciel n'écrasera pas ce fichier :\n{destination}\n\nChoisis une autre destination ou renomme le fichier existant.",
                                 parent=self.root)
            return
        if destination is not None and not destination.parent.exists():
            messagebox.showerror("Dossier introuvable", f"Le dossier de destination n'existe pas :\n{destination.parent}", parent=self.root)
            return
        self.busy = True
        self._set_controls(False)
        self.progress_bar.configure(mode="determinate", maximum=100)
        self.progress_bar["value"] = 0
        self.progress_text_var.set("Préparation de l'opération…")
        self.status_var.set(f"{action} en cours — ne retire pas le support USB.")
        total_source = source.stat().st_size if source.exists() else 0

        def progress(current: int, total: int) -> None:
            self.events.put(("progress", current, total))

        def worker() -> None:
            try:
                result = operation(progress)
                self.events.put(("success", action, source, destination, result, total_source, result_label))
            except Exception as exc:  # never log the secret; error text is shown only on screen
                self.events.put(("error", action, source, total_source, str(exc)))

        threading.Thread(target=worker, name="GNX-Worker", daemon=True).start()

    def run_security_audit(self) -> None:
        if self.busy:
            return
        if not messagebox.askokcancel(
            "GNX SECURITY AUDIT",
            "L'audit va créer des fichiers temporaires de test et enregistrer un rapport dans REPORTS. "
            "Aucun fichier personnel ne sera utilisé ni modifié. Continuer ?",
            parent=self.root,
        ):
            return
        self.busy = True
        self._set_controls(False)
        self.progress_bar.configure(mode="indeterminate")
        self.progress_bar.start(10)
        self.progress_text_var.set("Initialisation de l'audit…")
        self.status_var.set("GNX SECURITY AUDIT en cours — tests temporaires.")
        def worker() -> None:
            try:
                report = run_security_audit(
                    lambda message: self.events.put(("audit_progress", message))
                )
                self.events.put(("audit_done", report))
            except Exception as exc:
                self.events.put(("audit_error", f"{type(exc).__name__}: {exc}"))
        threading.Thread(target=worker, name="GNX-Security-Audit", daemon=True).start()

    def _show_audit_report(self, report: dict) -> None:
        window = tk.Toplevel(self.root)
        window.title("GNX SECURITY AUDIT — résultats")
        window.configure(bg=BG)
        window.geometry("820x680")
        window.minsize(650, 480)
        frame = tk.Frame(window, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        frame.pack(fill="both", expand=True, padx=14, pady=14)
        text_box = tk.Text(frame, bg="#07111e", fg=TEXT, insertbackground=TEXT,
                           relief="flat", wrap="word", font=("Consolas", 9),
                           padx=12, pady=12)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text_box.yview)
        text_box.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text_box.pack(side="left", fill="both", expand=True)
        text_box.insert("1.0", format_report(report))
        text_box.configure(state="disabled")
        tk.Button(window, text="FERMER", command=window.destroy, bg=PANEL_ALT, fg=CYAN,
                  activebackground=BORDER, activeforeground=TEXT, relief="flat",
                  padx=18, pady=2).pack(pady=(0, 12))

    def open_cryptanalysis_center(self) -> None:
        if getattr(self, "crypto_window", None) is not None and self.crypto_window.winfo_exists():
            self.crypto_window.lift()
            return
        win = tk.Toplevel(self.root)
        self.crypto_window = win
        win.title("GNX CRYPTANALYSIS CENTER — GNX-P1600 v2.1")
        win.configure(bg=BG)
        win.geometry("980x700")
        win.minsize(820, 580)
        header = tk.Frame(win, bg=BG)
        header.pack(fill="x", padx=20, pady=(18, 12))
        tk.Label(header, text="GNX CRYPTANALYSIS CENTER", bg=BG, fg=CYAN,
                 font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(header, text="Moteur de référence GNX-P1600 v2.1 • analyses expérimentales intégrées",
                 bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(4, 0))
        body = tk.Frame(win, bg=BG)
        body.pack(fill="both", expand=True, padx=20, pady=(0, 14))
        left = tk.Frame(body, bg=PANEL, highlightbackground=BORDER, highlightthickness=1, width=245)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)
        tk.Label(left, text="ANALYSES DISPONIBLES", bg=PANEL, fg=CYAN,
                 font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=14, pady=(15, 10))
        self.crypto_buttons = {}
        items = [
            ("avalanche", "01  AVALANCHE", "1 600 perturbations d'un bit"),
            ("differential", "02  DIFFÉRENTIELLE", "6 400 essais de propagation"),
            ("linear", "03  LINÉAIRE", "512 états • 128 masques"),
            ("algebraic", "04  ALGÉBRIQUE", "Degré ANF & S-box GF(2^5)"),
            ("collision", "05  COLLISIONS", "4 096 empreintes gnx_hash"),
            ("preimage", "06  PRÉIMAGES", "2 048 vecteurs cibles"),
            ("structural", "07  STRUCTURELLE", "Symétrie & points fixes"),
            ("integral", "08  INTÉGRALE", "Saturation cube 256 états"),
        ]
        left.configure(width=360)
        grid_wrap = tk.Frame(left, bg=PANEL)
        grid_wrap.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        grid_wrap.grid_columnconfigure(0, weight=1, uniform="lab_cols")
        grid_wrap.grid_columnconfigure(1, weight=1, uniform="lab_cols")
        ext_map = {"algebraic": "GNX-AC", "collision": "GNX-CC", "preimage": "GNX-PC", "structural": "GNX-SC", "integral": "GNX-IC"}
        def run_center_item(k: str) -> None:
            if k in ext_map:
                res = _gnx_ext_sim(ext_map[k])
                self.crypto_output.insert("end", "\n" + "-" * 56 + "\n" + res + "\n")
                self.crypto_output.see("end")
            else:
                self.start_cryptanalysis(k)
        for idx, (key, title, subtitle) in enumerate(items):
            box = tk.Frame(grid_wrap, bg=PANEL_ALT)
            box.grid(row=idx // 2, column=idx % 2, sticky="nsew", padx=4, pady=4)
            tk.Button(box, text=title, command=lambda k=key: run_center_item(k), bg="#123849", fg=CYAN, activebackground="#20566a", activeforeground=TEXT, relief="flat", cursor="hand2", font=("Segoe UI", 8, "bold"), padx=6, pady=6).pack(fill="x", padx=5, pady=(5, 2))
            tk.Label(box, text=subtitle, bg=PANEL_ALT, fg=MUTED, font=("Segoe UI", 7), wraplength=145, justify="left").pack(anchor="w", padx=6, pady=(0, 5))
        right=tk.Frame(body,bg=PANEL,highlightbackground=BORDER,highlightthickness=1)
        right.pack(side="left",fill="both",expand=True)
        top=tk.Frame(right,bg=PANEL); top.pack(fill="x",padx=14,pady=(12,7))
        tk.Label(top,text="CONSOLE DES RÉSULTATS",bg=PANEL,fg=CYAN,
                 font=("Segoe UI",9,"bold")).pack(side="left")
        tk.Button(top,text="OUVRIR LES RAPPORTS",command=self.open_crypto_reports,
                  bg=PANEL_ALT,fg=TEXT,activebackground=BORDER,relief="flat",
                  padx=10,pady=5).pack(side="right")
        tk.Button(top,text="🔍 AUDIT FICHIER & ENTROPIE",command=lambda:open_file_security_audit(self.root),bg="#0b2947",fg=CYAN,relief="flat",font=("Segoe UI",8,"bold"),padx=10,pady=5).pack(side="right",padx=(0,8))
        self.crypto_progress=ttk.Progressbar(right,style="GNX.Horizontal.TProgressbar",mode="indeterminate")
        self.crypto_progress.pack(fill="x",padx=14,pady=(0,8))
        self.crypto_output=tk.Text(right,bg="#07111e",fg=TEXT,insertbackground=TEXT,
                                   relief="flat",wrap="word",font=("Consolas",9),
                                   padx=12,pady=12)
        self.crypto_output.pack(fill="both",expand=True,padx=14,pady=(0,14))
        self.crypto_output.insert("1.0", "Centre prêt. Sélectionne une analyse à gauche.\n\n"
            "Les rapports sont enregistrés automatiquement dans REPORTS/CRYPTANALYSIS.\n"
            "Les analyses portent sur la permutation GNX-P1600 v2.1 et ne valident pas à elles seules une construction de chiffrement ou de hachage complète.\n")
        self.crypto_output.configure(state="disabled")
        win.protocol("WM_DELETE_WINDOW", win.withdraw)

    def _crypto_write(self, message: str) -> None:
        if getattr(self, "crypto_output", None) is None:
            return
        if not self.crypto_output.winfo_exists(): return
        self.crypto_output.configure(state="normal")
        self.crypto_output.insert("end", message + "\n")
        self.crypto_output.see("end")
        self.crypto_output.configure(state="disabled")

    def start_cryptanalysis(self, key: str) -> None:
        if getattr(self, "crypto_busy", False): return
        if not getattr(self, "crypto_window", None) or not self.crypto_window.winfo_exists(): return
        self.crypto_busy=True
        self.crypto_progress.stop()
        self.crypto_progress.configure(mode="determinate", maximum=100)
        self.crypto_progress["value"]=0
        self.tests_var.set("Tests : 1 en cours")
        self.progress_bar.stop(); self.progress_bar.configure(mode="determinate", maximum=100)
        self.progress_bar["value"]=0
        self.progress_text_var.set(f"Préparation : {key.upper()}")
        self.status_var.set(f"Campagne en cours : {key.upper()}")
        self._crypto_write(f"\n--- Démarrage : {key.upper()} ---")
        self.log_dashboard(f"[GNX] Campagne démarrée : {key.upper()}")
        def progress(message): self.events.put(("crypto_progress", key, message))
        def worker():
            try:
                report=ANALYSES[key](progress)
                self.events.put(("crypto_done", key, report))
            except Exception as exc:
                trace_text = traceback.format_exc()
                trace_path = None
                trace_content = (
                    f"GNX-P1600 v2.1 — {key.upper()}\\n"
                    f"Date : {datetime.now().astimezone().isoformat()}\\n"
                    f"Application : GABX NEXUS-CRYPT GNX-01 v0.11.6\\n\\n"
                    f"{trace_text}"
                )
                # Try writable locations so a protected installation folder
                # cannot silently prevent diagnostic-file creation.
                local_root = Path(os.environ.get(
                    "LOCALAPPDATA", str(Path.home() / "AppData" / "Local")
                ))
                candidates = [
                    Path(__file__).resolve().parent / "REPORTS" / "CRYPTANALYSIS",
                    local_root / "GABX TECHNOLOGY" / "GABX NEXUS-CRYPT" / "diagnostics",
                    Path(tempfile.gettempdir()) / "GABX_NEXUS_CRYPT" / "diagnostics",
                ]
                write_errors = []
                for diagnostic_dir in candidates:
                    try:
                        diagnostic_dir.mkdir(parents=True, exist_ok=True)
                        candidate = diagnostic_dir / "last_exception.txt"
                        candidate.write_text(trace_content, encoding="utf-8")
                        trace_path = candidate
                        break
                    except Exception as write_exc:
                        write_errors.append(
                            f"{diagnostic_dir}: {type(write_exc).__name__}: {write_exc}"
                        )
                if trace_path is None:
                    trace_text += "\\n\\n[ÉCHEC ENREGISTREMENT TRACE]\\n" + "\\n".join(write_errors)
                self.events.put(("crypto_error", key, f"{type(exc).__name__}: {exc}",
                                 str(trace_path) if trace_path else "", trace_text))
        threading.Thread(target=worker,name=f"GNX-Cryptanalysis-{key}",daemon=True).start()

    def open_crypto_reports(self) -> None:
        from pathlib import Path
        import os
        report_dir=Path(__file__).resolve().parent / "REPORTS" / "CRYPTANALYSIS"
        report_dir.mkdir(parents=True,exist_ok=True)
        try:
            if os.name == "nt": os.startfile(str(report_dir))
            else:
                import subprocess
                subprocess.Popen(["xdg-open",str(report_dir)])
        except Exception as exc:
            messagebox.showerror("Rapports GNX",str(exc),parent=self.crypto_window)

    def _set_controls(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for button in self.action_buttons:
            button.configure(state=state)
        if hasattr(self, "audit_button"):
            self.audit_button.configure(state=state)

    def _show_gnx_error(self, title: str, message: str) -> None:
        """Display a GNX-themed modal instead of the native Windows alert."""
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.configure(bg="#0B192C")
        dialog.resizable(False, False)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.geometry("520x220")
        dialog.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - 520) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - 220) // 2)
        dialog.geometry(f"520x220+{x}+{y}")

        shell = tk.Frame(dialog, bg="#0B192C", highlightthickness=1, highlightbackground="#E74C3C")
        shell.pack(fill="both", expand=True, padx=2, pady=2)
        tk.Label(shell, text="✕  ERREUR D’ANALYSE GNX", bg="#0B192C", fg="#E74C3C",
                 font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=20, pady=(18, 12))
        tk.Label(shell, text=message, bg="#0B192C", fg="#EAF2FA",
                 font=("Segoe UI", 10), wraplength=470, justify="left").pack(anchor="w", padx=20, pady=(0, 18))
        button = tk.Button(shell, text="FERMER", command=dialog.destroy,
                           bg="#172B43", fg="#FFFFFF", activebackground="#263D59",
                           activeforeground="#FFFFFF", relief="flat", padx=24, pady=7,
                           font=("Segoe UI", 9, "bold"), cursor="hand2")
        button.pack(anchor="e", padx=20, pady=(0, 16))
        dialog.bind("<Return>", lambda _event: dialog.destroy())
        dialog.bind("<Escape>", lambda _event: dialog.destroy())
        button.focus_set()

    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]
                if kind == "crypto_progress":
                    _kind, key, message = event
                    self._crypto_write(message)
                    import re
                    match=re.search(r"(\d+)\s*/\s*(\d+)", message)
                    if match:
                        current,total=map(int,match.groups())
                        percent=(100.0*current/total) if total else 0
                        self.progress_bar["value"]=percent
                        self.progress_text_var.set(f"{key.upper()} · {current:,}/{total:,} · {percent:.1f}%")
                        if getattr(self,"crypto_progress",None) and self.crypto_progress.winfo_exists():
                            self.crypto_progress["value"]=percent
                    else:
                        self.progress_text_var.set(f"{key.upper()} · étape en cours")
                    self.tests_var.set("Tests : 1 en cours")
                elif kind == "crypto_done":
                    _kind, key, report = event
                    self.crypto_busy = False
                    if getattr(self, "crypto_progress", None) and self.crypto_progress.winfo_exists():
                        self.crypto_progress.stop(); self.crypto_progress["value"]=100
                    self.progress_bar.stop(); self.progress_bar["value"]=100
                    self.tests_var.set("Tests : 0 en cours")
                    self.progress_text_var.set(f"{key.upper()} terminé · rapport sauvegardé")
                    self._crypto_write(json.dumps(report, indent=2, ensure_ascii=False))
                    self._crypto_write("Analyse terminée — rapport enregistré : " + report.get("report_file", ""))
                    self.refresh_results()
                    from datetime import datetime
                    finished_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
                    # Synchroniser le journal avec la ligne ajoutée dans « Derniers résultats ».
                    summary_parts = []
                    for metric_key in ("trials", "differential_trials", "samples"):
                        if isinstance(report.get(metric_key), (int, float)):
                            summary_parts.append(f"{report[metric_key]:,} échantillons")
                            break
                    for metric_key in ("mean_avalanche_percent", "mean_output_difference_percent", "maximum_absolute_bias"):
                        value = report.get(metric_key)
                        if isinstance(value, (int, float)):
                            label = "biais max." if metric_key == "maximum_absolute_bias" else "moyenne"
                            summary_parts.append(f"{label} : {value:.4f}" + ("" if metric_key == "maximum_absolute_bias" else " %"))
                            break
                    summary_text = " · ".join(summary_parts) if summary_parts else "rapport enregistré"
                    self.log_dashboard(f"[{finished_at}] [GNX] {key.upper()} TERMINÉ — {summary_text}. Résultat ajouté à « Derniers résultats ». Rapport : {report.get('report_file', 'voir REPORTS/CRYPTANALYSIS')}.")
                    self.status_var.set(f"Analyse {key.upper()} terminée — mesures enregistrées à {finished_at}.")
                elif kind == "crypto_error":
                    _kind, key, error_text, trace_path, trace_text = event
                    self.crypto_busy = False
                    if getattr(self, "crypto_progress", None) and self.crypto_progress.winfo_exists():
                        self.crypto_progress.stop()
                    self.progress_bar.stop(); self.tests_var.set("Tests : 0 en cours")
                    self.progress_text_var.set(f"{key.upper()} interrompu")
                    self.status_var.set(f"Échec technique : {key.upper()}")
                    from datetime import datetime
                    failed_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
                    self.log_dashboard(f"[{failed_at}] [GNX] ÉCHEC {key.upper()} — {error_text}")
                    if trace_path:
                        self.log_dashboard(f"[GNX] Trace technique enregistrée : {trace_path}")
                    self._crypto_write("ERREUR : " + error_text)
                    self._crypto_write("TRACEBACK COMPLET :\n" + trace_text)
                    detail = error_text + (f"\n\nTrace complète enregistrée dans :\n{trace_path}" if trace_path else "\n\nLa trace complète est visible dans le Centre GNX.")
                    self._show_gnx_error("Analyse GNX impossible", detail)
                elif kind == "audit_progress":
                    self.progress_text_var.set(event[1])
                elif kind == "audit_done":
                    report = event[1]
                    self.busy = False
                    self.progress_bar.stop()
                    self.progress_bar.configure(mode="determinate")
                    self.progress_bar["value"] = 100
                    self._set_controls(True)
                    summary = report["summary"]
                    self.progress_text_var.set(
                        f"Audit terminé — {summary['passed']} PASS / {summary['failed']} FAIL"
                    )
                    self.status_var.set("GNX SECURITY AUDIT terminé — rapport enregistré dans REPORTS.")
                    self._show_audit_report(report)
                elif kind == "audit_error":
                    self.busy = False
                    self.progress_bar.stop()
                    self.progress_bar.configure(mode="determinate")
                    self._set_controls(True)
                    self.progress_text_var.set("Audit interrompu")
                    self.status_var.set("Échec de GNX SECURITY AUDIT.")
                    messagebox.showerror("Audit impossible", event[1], parent=self.root)
                elif kind == "progress":
                    current, total = event[1], event[2]
                    if total > 0:
                        percent = min(100.0, (current / total) * 100)
                        self.progress_bar["value"] = percent
                        self.progress_text_var.set(f"{percent:.1f}%  •  {format_bytes(current)} / {format_bytes(total)}")
                    else:
                        self.progress_bar["value"] = 100
                        self.progress_text_var.set("100%  •  fichier vide authentifié")
                elif kind == "success":
                    _, action, source, destination, result, total_source, result_label = event
                    self.busy = False
                    self._set_controls(True)
                    self.progress_bar["value"] = 100
                    self.progress_text_var.set("Opération terminée")
                    if action == "Vérification":
                        message = f"INTÉGRITÉ VALIDÉE\n{result:,} octet(s) authentifié(s)."
                        self.status_var.set(f"Vérification réussie : {source.name}")
                    elif action == "GNX-HASH":
                        message = f"Empreinte GNX-HASH 1024 bits (expérimentale) :\n\n{result}"
                        self.status_var.set(f"GNX-HASH calculé : {source.name}")
                    else:
                        message = f"{result_label} :\n{result}"
                        self.status_var.set(f"{action} terminé : {source.name}")
                    self._record_history(action, source.name, total_source, "Réussi")
                    messagebox.showinfo(f"{action} terminé", message, parent=self.root)
                    self.refresh_history()
                elif kind == "error":
                    _, action, source, size, error = event
                    self.busy = False
                    self._set_controls(True)
                    self.progress_text_var.set("Opération interrompue")
                    self.status_var.set(f"Échec : {action}")
                    self._record_history(action, source.name, size, "Échec")
                    messagebox.showerror("Opération impossible", error, parent=self.root)
                    self.refresh_history()
        except queue.Empty:
            pass
        self.root.after(120, self._poll_events)

    def _load_history(self) -> list[dict[str, str]]:
        try:
            data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _record_history(self, action: str, filename: str, size: int, result: str) -> None:
        if not self.history_var.get():
            return
        try:
            HISTORY_DIR.mkdir(parents=True, exist_ok=True)
            history = self._load_history()
            history.insert(0, {
                "date": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M"),
                "action": action,
                "file": Path(filename).name[:80],
                "size": str(size),
                "result": result,
            })
            HISTORY_FILE.write_text(json.dumps(history[:HISTORY_LIMIT], ensure_ascii=False, indent=2),
                                    encoding="utf-8")
        except OSError as exc:
            self.status_var.set(f"Opération terminée ; historique non enregistré : {exc}")

    def refresh_history(self) -> None:
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        for item in self._load_history()[:8]:
            self.history_tree.insert("", "end", values=(item.get("date", ""),
                                                        item.get("action", ""),
                                                        item.get("file", "")))

    def clear_history(self) -> None:
        if not messagebox.askyesno("Effacer l'historique", "Supprimer l'historique local GNX-01 ?", parent=self.root):
            return
        try:
            HISTORY_FILE.unlink(missing_ok=True)
        except OSError as exc:
            messagebox.showerror("Impossible d'effacer", str(exc), parent=self.root)
            return
        self.refresh_history()
        self.status_var.set("Historique local effacé.")

    def refresh_volumes(self) -> None:
        self.current_volumes = detect_storage_volumes()
        labels = []
        for item in self.current_volumes:
            labels.append(f"{item['root']}  |  {item['kind']}  |  {item['label']}")
        self.volume_combo["values"] = labels
        if labels:
            self.volume_combo.current(0)
            self._show_volume(self.current_volumes[0])
            removable = sum(1 for item in self.current_volumes if item["priority"] == 0)
            self.status_var.set(f"Supports détectés : {len(labels)} volume(s), dont {removable} amovible(s) signalé(s).")
        else:
            self.volume_var.set("")
            self.volume_detail_var.set("Aucun support amovible détecté dans les emplacements connus.")

    def _on_volume_selected(self, _event=None) -> None:
        index = self.volume_combo.current()
        if 0 <= index < len(self.current_volumes):
            self._show_volume(self.current_volumes[index])

    def _show_volume(self, item: dict[str, object]) -> None:
        self.volume_detail_var.set(
            f"Racine : {item['root']}\n"
            f"Volume : {item['label']}\n"
            f"Type : {item['kind']}\n"
            f"Système de fichiers : {item['filesystem']}\n"
            f"Capacité : {format_bytes(int(item['total']))}\n"
            f"Utilisé : {format_bytes(int(item['used']))}\n"
            f"Libre : {format_bytes(int(item['free']))}"
        )

    def _on_close(self) -> None:
        if self.busy:
            messagebox.showwarning("Opération en cours", "Attends la fin de l'opération avant de fermer GNX-01.", parent=self.root)
            return
        self.root.destroy()


# Dashboard graphique fidèle à la maquette GABX fournie.
from dashboard_ui import (
    build_dashboard as _build_dashboard, card as _dashboard_card,
    big_button as _dashboard_big_button, show_info as _dashboard_show_info,
    show_dashboard as _dashboard_show, pick_file_action as _dashboard_pick_file,
    start_dashboard_analysis as _dashboard_start_analysis,
    log_dashboard as _dashboard_log, refresh_results as _dashboard_refresh_results,
    generate_pdf_report as _dashboard_generate_pdf,
)
GNXApp._build_ui = _build_dashboard
GNXApp.card = _dashboard_card
GNXApp.big_button = _dashboard_big_button
GNXApp.show_info = _dashboard_show_info
GNXApp.show_dashboard = _dashboard_show
GNXApp.pick_file_action = _dashboard_pick_file
GNXApp.start_dashboard_analysis = _dashboard_start_analysis
GNXApp.log_dashboard = _dashboard_log
GNXApp.refresh_results = _dashboard_refresh_results
GNXApp.generate_pdf_report = _dashboard_generate_pdf
GNXApp.update_system_metrics = __import__("dashboard_ui").update_system_metrics
GNXApp.draw_performance_chart = __import__("dashboard_ui").draw_performance_chart

def main() -> int:
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Impossible d'ouvrir l'interface graphique : {exc}", file=sys.stderr)
        return 2
    GNXApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())








