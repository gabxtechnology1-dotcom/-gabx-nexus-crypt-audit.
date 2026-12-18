from __future__ import annotations
import math, os, time
from collections import Counter
import tkinter as tk
from gnx.gnx_blockchain import GNXIntegrityLedger

BG, CARD, CYAN, TEXT, MUTED, GREEN, RED, GOLD = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#8faecb", "#35d9a5", "#ff647c", "#f3bd36"

_LAST_MONO = time.monotonic()
_LAST_WALL = time.time()

def _detect_en(widget: tk.Misc | None = None) -> bool:
    try:
        import gnx.gnx_i18n as m
        if getattr(m, "CURRENT_LANG", "fr") == "en":
            return True
    except Exception:
        pass
    try:
        root = widget.winfo_toplevel() if widget is not None else None
        if root and getattr(root, "master", None):
            root = root.master
        if root is not None:
            stack = [root]
            while stack:
                w = stack.pop()
                if "text" in w.keys() and str(w.cget("text")) in ("FR", "Dashboard", "Verify Results"):
                    return True
                stack.extend(w.winfo_children())
    except Exception:
        pass
    return False

def run_live_environment_audit() -> dict:
    """Exécute 3 contrôles d'intégrité environnementale en lecture seule."""
    global _LAST_MONO, _LAST_WALL
    # 1. Entropie de Shannon du générateur aléatoire matériel/OS
    sample = os.urandom(4096)
    counts = Counter(sample)
    entropy = -sum((c / 4096) * math.log2(c / 4096) for c in counts.values())
    entropy_ok = entropy >= 7.90

    # 2. Intégrité de la chaîne Blockchain gnx_hash
    try:
        ledger_ok, ledger_msg = GNXIntegrityLedger().verify_chain()
    except Exception as exc:
        ledger_ok, ledger_msg = False, str(exc)

    # 3. Cohérence temporelle (anti-rejeu / anti-falsification horloge)
    now_mono, now_wall = time.monotonic(), time.time()
    dt_mono = now_mono - _LAST_MONO
    dt_wall = now_wall - _LAST_WALL
    clock_ok = (dt_wall >= -2.0) and (abs(dt_wall - dt_mono) < 5.0 or dt_mono < 0.05)
    _LAST_MONO, _LAST_WALL = now_mono, now_wall

    overall_ok = entropy_ok and ledger_ok and clock_ok
    return {
        "ok": overall_ok,
        "entropy": entropy,
        "entropy_ok": entropy_ok,
        "ledger_ok": ledger_ok,
        "ledger_msg": ledger_msg,
        "clock_ok": clock_ok,
        "timestamp": time.strftime("%H:%M:%S"),
    }

def open_active_audit_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.geometry("740x510")
    win.configure(bg=BG)
    import ctypes
    win.update_idletasks()
    hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
    for attr in (20, 19):
        try: ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(ctypes.c_int(1)), 4)
        except Exception: pass
    win.lift(); win.focus_force()



    lbl_title = tk.Label(win, bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold"))
    lbl_title.pack(pady=(12, 2))
    lbl_sub = tk.Label(win, bg=BG, fg=MUTED, font=("Segoe UI", 9))
    lbl_sub.pack(pady=(0, 10))

    banner = tk.Label(win, bg="#06452f", fg=GREEN, font=("Segoe UI", 10, "bold"), pady=8)
    banner.pack(fill="x", padx=16, pady=(0, 10))

    cards = tk.Frame(win, bg=BG)
    cards.pack(fill="x", padx=16, pady=4)
    cards.grid_columnconfigure((0, 1, 2), weight=1, uniform="aud")

    c_ent = tk.Label(cards, bg=CARD, fg=TEXT, font=("Segoe UI", 9), justify="left", padx=10, pady=10, relief="flat")
    c_ent.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    c_led = tk.Label(cards, bg=CARD, fg=TEXT, font=("Segoe UI", 9), justify="left", padx=10, pady=10, relief="flat")
    c_led.grid(row=0, column=1, sticky="nsew", padx=3)
    c_clk = tk.Label(cards, bg=CARD, fg=TEXT, font=("Segoe UI", 9), justify="left", padx=10, pady=10, relief="flat")
    c_clk.grid(row=0, column=2, sticky="nsew", padx=(6, 0))

    log_box = tk.Text(win, height=11, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9), wrap="word", padx=10, pady=10)
    log_box.pack(fill="both", expand=True, padx=16, pady=10)

    auto_var = tk.BooleanVar(value=True)
    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=(0, 12))
    chk_auto = tk.Checkbutton(bar, variable=auto_var, bg=BG, fg=CYAN, selectcolor="#041222", activebackground=BG, activeforeground=CYAN, font=("Segoe UI", 9, "bold"))
    chk_auto.pack(side="left", padx=10)
    btn_now = tk.Button(bar, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=5, relief="flat", cursor="hand2")
    btn_now.pack(side="left", padx=6)

    def perform_scan(manual: bool = False) -> None:
        if not win.winfo_exists():
            return
        en = _detect_en(parent)
        res = run_live_environment_audit()

        win.title("GNX Active Shield — Real-Time Environment Auto-Audit" if en else "Bouclier Actif GNX — Auto-Audit Environnemental en Temps Réel")
        lbl_title.configure(text="ACTIVE CRYPTOGRAPHIC SHIELD & REAL-TIME AUTO-AUDIT" if en else "BOUCLIER CRYPTOGRAPHIQUE ACTIF & AUTO-AUDIT EN TEMPS RÉEL")
        lbl_sub.configure(text="Continuous verification of CSPRNG entropy, gnx_hash ledger integrity, and clock monotonicity" if en else "Vérification continue de l'entropie CSPRNG, de l'intégrité du registre gnx_hash et de l'horloge")
        chk_auto.configure(text="Continuous background audit (every 3s)" if en else "Audit continu en arrière-plan (toutes les 3 s)")
        btn_now.configure(text="⚡ Run Immediate Audit" if en else "⚡ Lancer un audit immédiat")

        if res["ok"]:
            banner.configure(bg="#06452f", fg=GREEN, text="✓ SHIELD ACTIVE — ENVIRONMENT VERIFIED & SAFE FOR ENCRYPTION" if en else "✓ BOUCLIER ACTIF — ENVIRONNEMENT VÉRIFIÉ & SÛR POUR LE CHIFFREMENT")
        else:
            banner.configure(bg="#4a1020", fg=RED, text="⚠ ALERT — ANOMALY DETECTED: CRITICAL OPERATIONS LOCKED" if en else "⚠ ALERTE — ANOMALIE DÉTECTÉE : OPÉRATIONS CRITIQUES VERROUILLÉES")

        c_ent.configure(text=(f"1. CSPRNG ENTROPY\n{res['entropy']:.5f} / 8.000 bits\nStatus: {'PASS ✓' if res['entropy_ok'] else 'LOW ⚠'}" if en else f"1. ENTROPIE CSPRNG\n{res['entropy']:.5f} / 8.000 bits\nStatut : {'CONFORME ✓' if res['entropy_ok'] else 'FAIBLE ⚠'}"))
        c_led.configure(text=(f"2. BLOCKCHAIN LEDGER\ngnx_hash chain\nStatus: {'INTACT ✓' if res['ledger_ok'] else 'BROKEN ⚠'}" if en else f"2. REGISTRE BLOCKCHAIN\nChaîne gnx_hash\nStatut : {'INTÈGRE ✓' if res['ledger_ok'] else 'ALTÉRÉ ⚠'}"))
        c_clk.configure(text=(f"3. TEMPORAL INTEGRITY\nMonotonic vs Wall clock\nStatus: {'SYNCED ✓' if res['clock_ok'] else 'DRIFT ⚠'}" if en else f"3. INTÉGRITÉ TEMPORELLE\nHorloge système\nStatut : {'SYNCHRONE ✓' if res['clock_ok'] else 'ANOMALIE ⚠'}"))

        tag = "[MANUAL]" if manual else "[AUTO]"
        line = (
            f"[{res['timestamp']}] {tag} Entropy={res['entropy']:.5f} | Ledger={'OK' if res['ledger_ok'] else 'FAIL'} | Clock={'OK' if res['clock_ok'] else 'DRIFT'} -> {'SHIELD GREEN' if res['ok'] else 'LOCKED'}\n"
            if en else
            f"[{res['timestamp']}] {tag} Entropie={res['entropy']:.5f} | Registre={'OK' if res['ledger_ok'] else 'ÉCHEC'} | Horloge={'OK' if res['clock_ok'] else 'DÉRIVE'} -> {'BOUCLIER VERT' if res['ok'] else 'VERROUILLÉ'}\n"
        )
        log_box.insert("end", line)
        log_box.see("end")

    def loop_scan() -> None:
        if not win.winfo_exists():
            return
        if auto_var.get():
            perform_scan(manual=False)
        win.after(3000, loop_scan)

    btn_now.configure(command=lambda: perform_scan(manual=True))
    perform_scan(manual=True)
    win.after(3000, loop_scan)


