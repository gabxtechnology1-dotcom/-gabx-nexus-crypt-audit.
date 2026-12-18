from __future__ import annotations
import base64, os, hmac
import tkinter as tk
from tkinter import messagebox
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gnx.gnx_hash import gnx_hash

BG, CARD, CYAN, TEXT, MUTED = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#8faecb"

def open_kdf_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX-KDF | Dérivation de Clé Souveraine (Scrypt + gnx_hash)")
    win.geometry("680x440")
    win.configure(bg=BG)

    tk.Label(win, text="GNX-KDF — DÉRIVATION DE CLÉ CRYPTOGRAPHIQUE", bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")).pack(pady=(12, 2))
    tk.Label(win, text="Dérivation résistante au matériel (Scrypt N=2^14) renforcée par empreinte gnx_hash", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 10))

    frm = tk.Frame(win, bg=CARD, padx=14, pady=12)
    frm.pack(fill="x", padx=16, pady=6)

    tk.Label(frm, text="Phrase secrète / Mot de passe :", bg=CARD, fg=TEXT).pack(anchor="w")
    pwd_entry = tk.Entry(frm, show="*", bg="#041222", fg=CYAN, insertbackground=CYAN, relief="flat", font=("Consolas", 10))
    pwd_entry.pack(fill="x", pady=(2, 8))

    tk.Label(frm, text="Sel aléatoire (Hexadécimal) :", bg=CARD, fg=TEXT).pack(anchor="w")
    salt_row = tk.Frame(frm, bg=CARD)
    salt_row.pack(fill="x", pady=(2, 8))
    salt_var = tk.StringVar(value=os.urandom(16).hex())
    tk.Entry(salt_row, textvariable=salt_var, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9)).pack(side="left", fill="x", expand=True)
    tk.Button(salt_row, text="Nouveau sel", command=lambda: salt_var.set(os.urandom(16).hex()), bg="#0b2947", fg=CYAN, relief="flat", cursor="hand2").pack(side="left", padx=(8, 0))

    out_box = tk.Text(win, height=6, bg="#041222", fg="#6ef79f", relief="flat", font=("Consolas", 9))
    out_box.pack(fill="both", expand=True, padx=16, pady=8)

    def derive():
        pwd = pwd_entry.get().encode("utf-8")
        if not pwd:
            return messagebox.showwarning("GNX-KDF", "Veuillez saisir un mot de passe.", parent=win)
        try:
            salt = bytes.fromhex(salt_var.get().strip())
            raw_dk = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(pwd)
            sovereign_key = gnx_hash(raw_dk + salt).hex()
            out_box.delete("1.0", "end")
            out_box.insert("1.0", f"Clé dérivée 256-bit (Hex) :\n{sovereign_key}\n\nBase64 :\n{base64.b64encode(bytes.fromhex(sovereign_key)).decode()}")
        except Exception as exc:
            messagebox.showerror("Erreur GNX-KDF", str(exc), parent=win)

    tk.Button(win, text="🔑 Dériver la clé 256 bits", command=derive, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=14, pady=6, relief="flat", cursor="hand2").pack(pady=(0, 12))

def open_mac_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX-MAC | Code d'Authentification de Message (gnx_hash)")
    win.geometry("680x460")
    win.configure(bg=BG)

    tk.Label(win, text="GNX-MAC — AUTHENTIFICATION & INTÉGRITÉ DE MESSAGE", bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")).pack(pady=(12, 2))
    tk.Label(win, text="Construction HMAC souveraine basée sur la fonction de hachage GNX-HASH", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 10))

    frm = tk.Frame(win, bg=CARD, padx=14, pady=12)
    frm.pack(fill="x", padx=16, pady=6)

    tk.Label(frm, text="Clé secrète partagée :", bg=CARD, fg=TEXT).pack(anchor="w")
    key_entry = tk.Entry(frm, bg="#041222", fg=CYAN, insertbackground=CYAN, relief="flat", font=("Consolas", 10))
    key_entry.insert(0, os.urandom(16).hex())
    key_entry.pack(fill="x", pady=(2, 8))

    tk.Label(frm, text="Message à authentifier :", bg=CARD, fg=TEXT).pack(anchor="w")
    msg_txt = tk.Text(frm, height=4, bg="#041222", fg=TEXT, insertbackground=CYAN, relief="flat", font=("Segoe UI", 9))
    msg_txt.insert("1.0", "Données critiques GABX TECHNOLOGY")
    msg_txt.pack(fill="x", pady=(2, 4))

    mac_var = tk.StringVar()
    tk.Entry(win, textvariable=mac_var, bg="#041222", fg="#6ef79f", relief="flat", font=("Consolas", 10)).pack(fill="x", padx=16, pady=8)

    def compute_gnx_mac(k: bytes, m: bytes) -> str:
        block_size = 64
        if len(k) > block_size:
            k = gnx_hash(k)
        k = k.ljust(block_size, b"\x00")
        o_pad = bytes(b ^ 0x5C for b in k)
        i_pad = bytes(b ^ 0x36 for b in k)
        return gnx_hash(o_pad + gnx_hash(i_pad + m)).hex()

    def run_mac():
        k = key_entry.get().encode("utf-8")
        m = msg_txt.get("1.0", "end-1c").encode("utf-8")
        mac_var.set(compute_gnx_mac(k, m))

    def verify_mac():
        k = key_entry.get().encode("utf-8")
        m = msg_txt.get("1.0", "end-1c").encode("utf-8")
        expected = compute_gnx_mac(k, m)
        if hmac.compare_digest(expected, mac_var.get().strip()):
            messagebox.showinfo("GNX-MAC", "Signature MAC valide : message authentique et non modifié ✓", parent=win)
        else:
            messagebox.showerror("GNX-MAC", "Signature MAC invalide : clé incorrecte ou message altéré !", parent=win)

    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=(0, 12))
    tk.Button(bar, text="🛡 Calculer le MAC", command=run_mac, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)
    tk.Button(bar, text="✓ Vérifier le MAC", command=verify_mac, bg="#0b2947", fg="#35d9a5", font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)

def open_aead_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX-AEAD | Chiffrement Authentifié (AES-256-GCM + gnx_hash)")
    win.geometry("720x520")
    win.configure(bg=BG)

    tk.Label(win, text="GNX-AEAD-256 — CHIFFREMENT AUTHENTIFIÉ AVEC DONNÉES ASSOCIÉES", bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")).pack(pady=(12, 2))
    tk.Label(win, text="Confidentialité + Intégrité + Authentification des métadonnées (AAD)", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 10))

    frm = tk.Frame(win, bg=CARD, padx=14, pady=10)
    frm.pack(fill="x", padx=16, pady=4)

    tk.Label(frm, text="Clé AEAD 256-bit (64 caractères hex) :", bg=CARD, fg=TEXT).pack(anchor="w")
    key_var = tk.StringVar(value=os.urandom(32).hex())
    k_row = tk.Frame(frm, bg=CARD)
    k_row.pack(fill="x", pady=(2, 6))
    tk.Entry(k_row, textvariable=key_var, bg="#041222", fg=CYAN, relief="flat", font=("Consolas", 9)).pack(side="left", fill="x", expand=True)
    tk.Button(k_row, text="Générer clé", command=lambda: key_var.set(os.urandom(32).hex()), bg="#0b2947", fg=CYAN, relief="flat", cursor="hand2").pack(side="left", padx=(8, 0))

    tk.Label(frm, text="Données associées authentifiées (AAD — non chiffrées mais protégées) :", bg=CARD, fg=TEXT).pack(anchor="w")
    aad_entry = tk.Entry(frm, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9))
    aad_entry.insert(0, "GABX-HEADER-v1|CONFIDENTIAL")
    aad_entry.pack(fill="x", pady=(2, 6))

    tk.Label(frm, text="Texte en clair / Paquet chiffré :", bg=CARD, fg=TEXT).pack(anchor="w")
    io_txt = tk.Text(win, height=9, bg="#041222", fg="#6ef79f", insertbackground=CYAN, relief="flat", font=("Consolas", 9))
    io_txt.insert("1.0", "Message confidentiel protégé par GNX-AEAD-256.")
    io_txt.pack(fill="both", expand=True, padx=16, pady=6)

    def do_encrypt():
        try:
            key = bytes.fromhex(key_var.get().strip())
            nonce = os.urandom(12)
            aad = aad_entry.get().encode("utf-8")
            pt = io_txt.get("1.0", "end-1c").encode("utf-8")
            ct = AESGCM(key).encrypt(nonce, pt, aad)
            token = f"{nonce.hex()}.{ct.hex()}"
            io_txt.delete("1.0", "end")
            io_txt.insert("1.0", token)
        except Exception as exc:
            messagebox.showerror("Erreur GNX-AEAD", str(exc), parent=win)

    def do_decrypt():
        try:
            key = bytes.fromhex(key_var.get().strip())
            aad = aad_entry.get().encode("utf-8")
            parts = io_txt.get("1.0", "end-1c").strip().split(".")
            if len(parts) != 2:
                raise ValueError("Format de jeton invalide (attendu : nonce.ciphertext).")
            pt = AESGCM(key).decrypt(bytes.fromhex(parts[0]), bytes.fromhex(parts[1]), aad).decode("utf-8")
            io_txt.delete("1.0", "end")
            io_txt.insert("1.0", pt)
            messagebox.showinfo("GNX-AEAD", "Déchiffrement et vérification AAD réussis ✓", parent=win)
        except Exception:
            messagebox.showerror("GNX-AEAD", "Échec d'authentification : clé, AAD ou texte chiffré invalide.", parent=win)

    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=(0, 12))
    tk.Button(bar, text="🔒 Chiffrer (AEAD)", command=do_encrypt, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)
    tk.Button(bar, text="🔓 Déchiffrer & Vérifier", command=do_decrypt, bg="#0b2947", fg="#35d9a5", font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=6)
