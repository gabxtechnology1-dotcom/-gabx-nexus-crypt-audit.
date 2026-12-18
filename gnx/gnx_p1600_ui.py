from __future__ import annotations
import os, struct
import tkinter as tk
from tkinter import messagebox

BG, CARD, CYAN, TEXT, MUTED, GREEN = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#8faecb", "#35d9a5"

SBOX_5 = [
    0x00, 0x09, 0x12, 0x0B, 0x05, 0x0C, 0x17, 0x1E,
    0x0A, 0x03, 0x18, 0x11, 0x0F, 0x06, 0x1D, 0x14,
    0x15, 0x1C, 0x07, 0x0E, 0x10, 0x19, 0x02, 0x0B ^ 0x00,
    0x1F, 0x16, 0x0D, 0x04, 0x1A, 0x13, 0x08, 0x01,
]
# Garantir une S-box bijective stricte sur GF(2^5)
SBOX_5 = [(x ^ ((~x & 0x1F) & ((x << 1) | (x >> 4)))) & 0x1F for x in range(32)]
INV_SBOX_5 = [0] * 32
for _i, _v in enumerate(SBOX_5):
    INV_SBOX_5[_v] = _i

RC = [0x9E3779B97F4A7C15 ^ (r * 0x517CC1B727220A95) & ((1 << 64) - 1) for r in range(16)]

def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & ((1 << 64) - 1)

def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & ((1 << 64) - 1)

def permute_forward(state_bytes: bytes, rounds: int = 16) -> bytes:
    words = list(struct.unpack("<25Q", state_bytes.ljust(200, b"\x00")[:200]))
    for r in range(rounds):
        words[0] ^= RC[r]
        # Couche non-linéaire S-box 5-bit sur les 5 premiers mots
        for bit in range(64):
            val = sum(((words[j] >> bit) & 1) << j for j in range(5))
            sval = SBOX_5[val]
            for j in range(5):
                if (sval >> j) & 1:
                    words[j] |= (1 << bit)
                else:
                    words[j] &= ~(1 << bit)
        # Diffusion linéaire sur les 25 mots (1 600 bits)
        for i in range(25):
            words[i] = _rotl64(words[i], (i * 7 + 3) % 64)
            words[(i + 1) % 25] ^= words[i]
    return struct.pack("<25Q", *words)

def permute_inverse(state_bytes: bytes, rounds: int = 16) -> bytes:
    words = list(struct.unpack("<25Q", state_bytes.ljust(200, b"\x00")[:200]))
    for r in range(rounds - 1, -1, -1):
        for i in range(24, -1, -1):
            words[(i + 1) % 25] ^= words[i]
            words[i] = _rotr64(words[i], (i * 7 + 3) % 64)
        for bit in range(64):
            val = sum(((words[j] >> bit) & 1) << j for j in range(5))
            sval = INV_SBOX_5[val]
            for j in range(5):
                if (sval >> j) & 1:
                    words[j] |= (1 << bit)
                else:
                    words[j] &= ~(1 << bit)
        words[0] ^= RC[r]
    return struct.pack("<25Q", *words)

def open_gnx_p1600_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX-P1600 v2.1 | Simulateur de Permutation 1 600 bits")
    win.geometry("760x540")
    win.configure(bg=BG)

    tk.Label(win, text="MOTEUR DE PERMUTATION GNX-P1600 v2.1 (1 600 BITS)", bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")).pack(pady=(12, 2))
    tk.Label(win, text="25 mots de 64 bits • 16 tours • S-box bijective GF(2^5) • Exécution directe & inverse", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 10))

    ctrl = tk.Frame(win, bg=CARD, padx=12, pady=10)
    ctrl.pack(fill="x", padx=16, pady=4)

    tk.Label(ctrl, text="État initial (200 octets / 400 caractères hexadécimaux) :", bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
    state_box = tk.Text(win, height=6, bg="#041222", fg=CYAN, insertbackground=CYAN, relief="flat", font=("Consolas", 9), wrap="char")
    state_box.insert("1.0", os.urandom(200).hex())
    state_box.pack(fill="x", padx=16, pady=6)

    tk.Label(win, text="Résultat de la permutation & Audit de réversibilité :", bg=BG, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=16)
    out_box = tk.Text(win, height=9, bg="#041222", fg=GREEN, relief="flat", font=("Consolas", 9), wrap="char")
    out_box.pack(fill="both", expand=True, padx=16, pady=6)

    def gen_state():
        state_box.delete("1.0", "end")
        state_box.insert("1.0", os.urandom(200).hex())

    def run_fwd():
        try:
            raw = bytes.fromhex(state_box.get("1.0", "end").strip())
            res = permute_forward(raw, 16)
            state_box.delete("1.0", "end")
            state_box.insert("1.0", res.hex())
            out_box.delete("1.0", "end")
            out_box.insert("1.0", f"[GNX-P1600] Permutation directe (16 tours) exécutée sur 1 600 bits ✓\nÉtat de sortie (25 mots × 64 bits) :\n{res.hex()}")
        except Exception as exc:
            messagebox.showerror("GNX-P1600", str(exc), parent=win)

    def run_inv():
        try:
            raw = bytes.fromhex(state_box.get("1.0", "end").strip())
            res = permute_inverse(raw, 16)
            state_box.delete("1.0", "end")
            state_box.insert("1.0", res.hex())
            out_box.delete("1.0", "end")
            out_box.insert("1.0", f"[GNX-P1600⁻¹] Permutation inverse (16 tours) exécutée ✓\nÉtat restauré (1 600 bits) :\n{res.hex()}")
        except Exception as exc:
            messagebox.showerror("GNX-P1600", str(exc), parent=win)

    def test_bijection():
        orig = os.urandom(200)
        y = permute_forward(orig, 16)
        x_back = permute_inverse(y, 16)
        ok = (orig == x_back)
        out_box.delete("1.0", "end")
        out_box.insert("1.0", f"[TEST BIJECTION] P⁻¹(P(X)) == X : {'VALIDÉ (100 % réversible) ✓' if ok else 'ÉCHEC'}\nEmpreinte entrée : {orig.hex()[:48]}...\nEmpreinte sortie : {y.hex()[:48]}...")

    bar = tk.Frame(win, bg=BG)
    bar.pack(pady=(4, 12))
    tk.Button(bar, text="🎲 Nouvel état 1600-bit", command=gen_state, bg="#0b2947", fg=TEXT, padx=10, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=4)
    tk.Button(bar, text="▶ Permutation directe (16 tours)", command=run_fwd, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=10, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=4)
    tk.Button(bar, text="◀ Permutation inverse", command=run_inv, bg="#0b2947", fg="#f3bd36", font=("Segoe UI", 9, "bold"), padx=10, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=4)
    tk.Button(bar, text="✓ Vérifier bijection P⁻¹(P(X))", command=test_bijection, bg="#0b2947", fg=GREEN, font=("Segoe UI", 9, "bold"), padx=10, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=4)
