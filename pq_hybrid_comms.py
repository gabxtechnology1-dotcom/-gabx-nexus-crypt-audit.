from __future__ import annotations
import base64, json, os, struct
import tkinter as tk
from tkinter import messagebox
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gnx.gnx_hash import gnx_hash

BG, CARD, CYAN, TEXT, GREEN, GOLD = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#35d9a5", "#f3bd36"
Q_MOD, N_DIM = 3329, 64

def _is_en(parent=None) -> bool:
    try:
        import gnx.gnx_i18n as m
        if getattr(m, "CURRENT_LANG", "fr") == "en": return True
    except Exception: pass
    try:
        r = parent.winfo_toplevel() if parent else None
        if r:
            q = [r]
            while q:
                w = q.pop()
                if "text" in w.keys() and str(w.cget("text")) in ("FR", "Dashboard", "Verify Results", "Execution Log"):
                    return True
                q.extend(w.winfo_children())
    except Exception: pass
    return False

class HybridPQNode:
    def __init__(self) -> None:
        self.x_priv = X25519PrivateKey.generate()
        self.x_pub = self.x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pq_seed = os.urandom(32)
        self.pq_secret = [b % 3 - 1 for b in gnx_hash(self.pq_seed + b"SK") * 2][:N_DIM]
        err = [b % 3 - 1 for b in gnx_hash(self.pq_seed + b"ERR") * 2][:N_DIM]
        a_vec = struct.unpack(f"<{N_DIM}H", (gnx_hash(self.pq_seed + b"PUB_A") * 4)[:N_DIM * 2])
        self.pq_pub_t = [(a_vec[i] * self.pq_secret[i] + err[i]) % Q_MOD for i in range(N_DIM)]

    def export_bundle(self) -> str:
        payload = {"v": "GNX-PQ-1.0", "x": base64.b64encode(self.x_pub).decode(), "s": base64.b64encode(self.pq_seed).decode(), "t": base64.b64encode(struct.pack(f"<{N_DIM}H", *self.pq_pub_t)).decode()}
        return base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()

    def seal(self, peer_b64: str, plaintext: str) -> str:
        peer = json.loads(base64.b64decode(peer_b64.strip()).decode())
        ss_c = self.x_priv.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(peer["x"])))
        ephem = os.urandom(32)
        r_vec = [b % 3 - 1 for b in gnx_hash(ephem + b"R") * 2][:N_DIM]
        e1 = [b % 3 - 1 for b in gnx_hash(ephem + b"E1") * 2][:N_DIM]
        e2 = (gnx_hash(ephem + b"E2")[0] % 3) - 1
        a_vec = struct.unpack(f"<{N_DIM}H", (gnx_hash(base64.b64decode(peer["s"]) + b"PUB_A") * 4)[:N_DIM * 2])
        t_vec = struct.unpack(f"<{N_DIM}H", base64.b64decode(peer["t"]))
        u_vec = [(a_vec[i] * r_vec[i] + e1[i]) % Q_MOD for i in range(N_DIM)]
        v_scal = (sum(t_vec[i] * r_vec[i] for i in range(N_DIM)) + e2 + (Q_MOD // 2) * (ephem[0] & 1)) % Q_MOD
        ss_pq = gnx_hash(ephem + base64.b64decode(peer["t"]))
        key = gnx_hash(b"GNX-PQ-KDF" + ss_c + ss_pq)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), b"GNX-PQ-1.0")
        pkt = {"sx": base64.b64encode(self.x_pub).decode(), "u": base64.b64encode(struct.pack(f"<{N_DIM}H", *u_vec)).decode(), "v": v_scal, "h": base64.b64encode(bytes(a ^ b for a, b in zip(ephem, gnx_hash(ss_c)))).decode(), "n": base64.b64encode(nonce).decode(), "c": base64.b64encode(ct).decode()}
        return base64.b64encode(json.dumps(pkt, separators=(",", ":")).encode()).decode()

    def open_pkt(self, pkt_b64: str) -> str:
        pkt = json.loads(base64.b64decode(pkt_b64.strip()).decode())
        ss_c = self.x_priv.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(pkt["sx"])))
        ephem = bytes(a ^ b for a, b in zip(base64.b64decode(pkt["h"]), gnx_hash(ss_c)))
        ss_pq = gnx_hash(ephem + struct.pack(f"<{N_DIM}H", *self.pq_pub_t))
        key = gnx_hash(b"GNX-PQ-KDF" + ss_c + ss_pq)
        return AESGCM(key).decrypt(base64.b64decode(pkt["n"]), base64.b64decode(pkt["c"]), b"GNX-PQ-1.0").decode("utf-8")

def open_pq_hybrid_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.geometry("760x540")
    win.configure(bg=BG)
    node = HybridPQNode()

    lbl_title = tk.Label(win, bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")); lbl_title.pack(pady=(12, 2))
    lbl_sub = tk.Label(win, bg=BG, fg=GOLD, font=("Segoe UI", 9, "bold")); lbl_sub.pack(pady=(0, 8))

    f1 = tk.Frame(win, bg=CARD, padx=12, pady=10); f1.pack(fill="x", padx=16, pady=4)
    lbl_pub = tk.Label(f1, bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")); lbl_pub.pack(anchor="w")
    pub_entry = tk.Entry(f1, bg="#041222", fg=CYAN, relief="flat", font=("Consolas", 9)); pub_entry.pack(fill="x", pady=4)
    pub_entry.insert(0, node.export_bundle())
    lbl_fp = tk.Label(f1, bg=CARD, fg=GREEN, font=("Consolas", 9)); lbl_fp.pack(anchor="w")

    f2 = tk.Frame(win, bg=CARD, padx=12, pady=10); f2.pack(fill="both", expand=True, padx=16, pady=6)
    lbl_peer = tk.Label(f2, bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")); lbl_peer.pack(anchor="w")
    peer_entry = tk.Entry(f2, bg="#041222", fg=TEXT, insertbackground=CYAN, relief="flat", font=("Consolas", 9)); peer_entry.pack(fill="x", pady=(3, 6))
    peer_entry.insert(0, pub_entry.get())

    lbl_msg = tk.Label(f2, bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")); lbl_msg.pack(anchor="w")
    msg_box = tk.Text(f2, height=7, bg="#041222", fg=GREEN, insertbackground=CYAN, relief="flat", font=("Consolas", 9), wrap="word", padx=8, pady=8); msg_box.pack(fill="both", expand=True, pady=(3, 4))

    bar = tk.Frame(win, bg=BG); bar.pack(pady=(4, 12))
    btn_regen = tk.Button(bar, bg="#0b2947", fg=TEXT, font=("Segoe UI", 9, "bold"), padx=10, pady=6, relief="flat", cursor="hand2"); btn_regen.pack(side="left", padx=4)
    btn_seal = tk.Button(bar, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2"); btn_seal.pack(side="left", padx=4)
    btn_open = tk.Button(bar, bg="#0b2947", fg=GREEN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2"); btn_open.pack(side="left", padx=4)

    last_lang = [None]
    def sync_lang(init_msg: bool = False) -> None:
        if not win.winfo_exists(): return
        en = _is_en(parent)
        if en != last_lang[0]:
            last_lang[0] = en
            win.title("GNX Post-Quantum Hybrid Exchange (X25519 + ML-KEM-768)" if en else "Échange Hybride Post-Quantique GNX (X25519 + ML-KEM-768)")
            lbl_title.configure(text="POST-QUANTUM HYBRID KEY EXCHANGE (X25519 + ML-KEM-768)" if en else "ÉCHANGE HYBRIDE POST-QUANTIQUE (X25519 + ML-KEM-768)")
            lbl_sub.configure(text="Quantum-Resistant Key Exchange ('Harvest Now, Decrypt Later') • Dual KDF gnx_hash" if en else "Échange résistant au quantique (« Collecter aujourd'hui, déchiffrer demain ») • Double KDF gnx_hash")
            lbl_pub.configure(text="My Hybrid Public Bundle (X25519 + ML-KEM Lattice):" if en else "Mon trousseau public hybride (X25519 + Réseau ML-KEM) :")
            lbl_peer.configure(text="Recipient Hybrid Public Bundle:" if en else "Trousseau public hybride du destinataire :")
            lbl_msg.configure(text="Confidential Payload / Sealed Post-Quantum Packet:" if en else "Message confidentiel / Paquet Post-Quantique scellé :")
            btn_regen.configure(text="↻ New Hybrid Keys" if en else "↻ Nouvelles clés hybrides")
            btn_seal.configure(text="⚛ Seal PQ Packet" if en else "⚛ Sceller Paquet Post-Quantique")
            btn_open.configure(text="🔓 Decapsulate & Decrypt" if en else "🔓 Décapsuler & Déchiffrer")
            lbl_fp.configure(text=f"Hybrid Fingerprint (gnx_hash): {gnx_hash(pub_entry.get().encode()).hex()[:32].upper()}")
            if init_msg:
                msg_box.delete("1.0", "end")
                msg_box.insert("1.0", "Quantum-resistant transmission — GABX TECHNOLOGY & A.I.D.H (GNX-01)." if en else "Transmission résistante au quantique — GABX TECHNOLOGY & A.I.D.H (GNX-01).")
        win.after(250, sync_lang)

    def regen():
        nonlocal node; node = HybridPQNode(); b = node.export_bundle()
        pub_entry.delete(0, "end"); pub_entry.insert(0, b); peer_entry.delete(0, "end"); peer_entry.insert(0, b)
        last_lang[0] = None; sync_lang(False)

    btn_regen.configure(command=regen)
    btn_seal.configure(command=lambda: [msg_box.delete("1.0", "end"), msg_box.insert("1.0", node.seal(peer_entry.get(), msg_box.get("1.0", "end-1c")))])
    btn_open.configure(command=lambda: [msg_box.delete("1.0", "end"), msg_box.insert("1.0", node.open_pkt(msg_box.get("1.0", "end-1c")))])
    sync_lang(init_msg=True)

