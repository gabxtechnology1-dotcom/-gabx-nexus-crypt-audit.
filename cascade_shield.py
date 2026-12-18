from __future__ import annotations
from active_shield_audit import run_live_environment_audit
import os, struct, hmac
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from gnx.gnx_hash import gnx_hash

BG, CARD, CYAN, TEXT, MUTED, GREEN, GOLD = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#8faecb", "#35d9a5", "#f3bd36"
MAGIC = b"GNX-CASCADE-V1\x00\x01"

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
                if "text" in w.keys():
                    t = str(w.cget("text"))
                    if t == "FR" or t in ("Dashboard", "Verify Results", "Execution Log"):
                        return True
                stack.extend(w.winfo_children())
    except Exception:
        pass
    return False

def _derive_three_keys(password: str, salt: bytes) -> tuple[bytes, bytes, bytes]:
    master = Scrypt(salt=salt, length=96, n=2**14, r=8, p=1).derive(password.encode("utf-8"))
    return master[:32], master[32:64], master[64:96]

def _gnx_layer_xor(data: bytes, key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    blocks = (len(data) + 31) // 32
    for ctr in range(blocks):
        ks = gnx_hash(key + nonce + struct.pack("<Q", ctr))
        start = ctr * 32
        chunk = data[start:start + 32]
        for i, b in enumerate(chunk):
            out[start + i] = b ^ ks[i]
    return bytes(out)

def cascade_encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    salt = os.urandom(16)
    n1, n2, n3 = os.urandom(12), os.urandom(12), os.urandom(16)
    k1, k2, k3 = _derive_three_keys(password, salt)
    c1 = AESGCM(k1).encrypt(n1, plaintext, MAGIC)
    c2 = ChaCha20Poly1305(k2).encrypt(n2, c1, MAGIC + n1)
    c3 = _gnx_layer_xor(c2, k3, n3)
    mac = gnx_hash(k3 + MAGIC + salt + n1 + n2 + n3 + c3)
    return MAGIC + salt + n1 + n2 + n3 + mac + c3

def cascade_decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < 104 or not blob.startswith(MAGIC):
        raise ValueError("Invalid GNX-CASCADE header.")
    salt = blob[16:32]
    n1, n2, n3 = blob[32:44], blob[44:56], blob[56:72]
    mac_expected = blob[72:104]
    c3 = blob[104:]
    k1, k2, k3 = _derive_three_keys(password, salt)
    mac_actual = gnx_hash(k3 + MAGIC + salt + n1 + n2 + n3 + c3)
    if not hmac.compare_digest(mac_expected, mac_actual):
        raise ValueError("Layer 3 (GNX-HASH) authentication failed.")
    c2 = _gnx_layer_xor(c3, k3, n3)
    c1 = ChaCha20Poly1305(k2).decrypt(n2, c2, MAGIC + n1)
    return AESGCM(k1).decrypt(n1, c1, MAGIC)

def open_cascade_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.geometry("720x500")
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
    lbl_sub = tk.Label(win, bg=BG, fg=GOLD, font=("Segoe UI", 9, "bold"))
    lbl_sub.pack(pady=(0, 10))

    frm = tk.Frame(win, bg=CARD, padx=14, pady=12)
    frm.pack(fill="x", padx=16, pady=6)

    lbl_pwd = tk.Label(frm, bg=CARD, fg=TEXT)
    lbl_pwd.pack(anchor="w")
    pwd_entry = tk.Entry(frm, show="*", bg="#041222", fg=CYAN, insertbackground=CYAN, relief="flat", font=("Consolas", 10))
    pwd_entry.pack(fill="x", pady=(3, 8))

    file_var = tk.StringVar()
    lbl_file = tk.Label(frm, bg=CARD, fg=TEXT)
    lbl_file.pack(anchor="w")
    row = tk.Frame(frm, bg=CARD)
    row.pack(fill="x", pady=(3, 4))
    tk.Entry(row, textvariable=file_var, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9)).pack(side="left", fill="x", expand=True)
    btn_browse = tk.Button(row, command=lambda: file_var.set(filedialog.askopenfilename(parent=win) or file_var.get()), bg="#0b2947", fg=CYAN, relief="flat", padx=10)
    btn_browse.pack(side="left", padx=(8, 0))

    log_box = tk.Text(win, height=8, bg="#041222", fg=GREEN, relief="flat", font=("Consolas", 9), wrap="word", padx=10, pady=10)
    log_box.pack(fill="both", expand=True, padx=16, pady=8)

    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=(0, 12))
    btn_enc = tk.Button(bar, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2")
    btn_enc.pack(side="left", padx=6)
    btn_dec = tk.Button(bar, bg="#0b2947", fg=GREEN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2")
    btn_dec.pack(side="left", padx=6)

    last_lang = [None]

    def sync_lang(force_reset_log: bool = False) -> None:
        if not win.winfo_exists():
            return
        en = _detect_en(parent)
        if en != last_lang[0]:
            last_lang[0] = en
            win.title("GNX Triple-Cascade Shield (AES-256 + ChaCha20 + GNX-P1600)" if en else "Bouclier Triple Cascade GNX (AES-256 + ChaCha20 + GNX-P1600)")
            lbl_title.configure(text="GNX TRIPLE-CASCADE ENCRYPTION SHIELD" if en else "BOUCLIER DE CHIFFREMENT EN CASCADE (3 COUCHES)")
            lbl_sub.configure(text="Layer 1: AES-256-GCM  →  Layer 2: ChaCha20-Poly1305  →  Layer 3: GNX-P1600 Stream + MAC" if en else "Couche 1 : AES-256-GCM  →  Couche 2 : ChaCha20-Poly1305  →  Couche 3 : Flux GNX-P1600 + MAC")
            lbl_pwd.configure(text="Master Passphrase (derives 3 independent 256-bit keys):" if en else "Phrase secrète maître (dérive 3 clés 256-bit indépendantes) :")
            lbl_file.configure(text="Target File:" if en else "Fichier cible :")
            btn_browse.configure(text="Browse..." if en else "Parcourir...")
            btn_enc.configure(text="🛡 Triple-Cascade Encrypt (.gnx3)" if en else "🛡 Chiffrer Triple Cascade (.gnx3)")
            btn_dec.configure(text="🔓 Verify & Decrypt 3 Layers" if en else "🔓 Vérifier & Déchiffrer les 3 couches")
            cur_log = log_box.get("1.0", "end-1c").strip()
            if force_reset_log or cur_log.startswith(("Ready.", "Prêt.")):
                log_box.delete("1.0", "end")
                log_box.insert("1.0", "Ready. Select a file and enter a passphrase to apply 3-layer cascade protection.\n" if en else "Prêt. Sélectionnez un fichier et entrez une phrase secrète pour appliquer la protection en 3 couches.\n")
        win.after(300, sync_lang)

    def run_op(encrypt_mode: bool) -> None:
        en = _detect_en(parent)
        pwd = pwd_entry.get()
        src = Path(file_var.get().strip())
        if not pwd or not src.is_file():
            messagebox.showwarning('GNX Cascade', 'Please provide a valid file and passphrase.' if en else 'Veuillez choisir un fichier valide et saisir un mot de passe.', parent=win)
            return
        if not run_live_environment_audit()['ok']:
            messagebox.showerror('GNX Active Shield', 'Critical operation blocked: environment integrity check failed!' if en else 'Opération critique bloquée : échec de l\'auto-audit !', parent=win)
            return
        try:
            raw = src.read_bytes()
            if encrypt_mode:
                res = cascade_encrypt_bytes(raw, pwd)
                dst = src.with_suffix(src.suffix + '.gnx3')
                dst.write_bytes(res)
                msg = f'[OK] 3-Layer Cascade Encryption completed:\n  Output: {dst.name} ({len(res):,} bytes)' if en else f'[OK] Chiffrement Triple Cascade terminé :\n  Sortie : {dst.name} ({len(res):,} octets)'
            else:
                res = cascade_decrypt_bytes(raw, pwd)
                dst = src.with_name(src.name[:-5] if src.name.endswith('.gnx3') else src.name + '.dec')
                dst.write_bytes(res)
                msg = f'[OK] All 3 layers verified & decrypted:\n  Restored: {dst.name} ({len(res):,} bytes)' if en else f'[OK] Les 3 couches sont vérifiées et déchiffrées :\n  Restauré : {dst.name} ({len(res):,} octets)'
            log_box.insert('end', '\n' + msg + '\n')
            log_box.see('end')
        except Exception as exc:
            messagebox.showerror('GNX Cascade', str(exc), parent=win)

    btn_enc.configure(command=lambda: run_op(True))
    btn_dec.configure(command=lambda: run_op(False))
    sync_lang(force_reset_log=True)



