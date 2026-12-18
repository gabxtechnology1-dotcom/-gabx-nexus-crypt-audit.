from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox
from gnx.gnx_secure_comms import generate_node_identity, seal_packet, open_packet
from gnx.gnx_blockchain import GNXIntegrityLedger

BG = "#04101f"
CARD = "#08203a"
CYAN = "#55eee4"
TEXT = "#eef6fc"
MUTED = "#8faecb"

def open_secure_comms_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX-01 | Communications Sécurisées (X25519 + AES-GCM-256)")
    win.geometry("760x620")
    win.configure(bg=BG)

    tk.Label(win, text="CANAL DE COMMUNICATIONS CHIFFRÉES GNX-01", bg=BG, fg=CYAN, font=("Segoe UI", 13, "bold")).pack(pady=(12, 2))
    tk.Label(win, text="Échange de clés éphémères X25519 • Dérivation HKDF-gnx_hash • Chiffrement authentifié AES-256-GCM", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 10))

    # Identité locale
    id_frame = tk.LabelFrame(win, text=" 1. Identité locale du poste ", bg=CARD, fg=CYAN, font=("Segoe UI", 9, "bold"), padx=10, pady=8)
    id_frame.pack(fill="x", padx=14, pady=6)

    identity = generate_node_identity("POSTE-GABX")
    priv_var = tk.StringVar(value=identity.private_key_b64)
    pub_var = tk.StringVar(value=identity.public_key_b64)
    fp_var = tk.StringVar(value=f"Empreinte souveraine : {identity.fingerprint}")

    row1 = tk.Frame(id_frame, bg=CARD)
    row1.pack(fill="x", pady=2)
    tk.Label(row1, text="Ma clé publique (à partager) :", bg=CARD, fg=TEXT, font=("Segoe UI", 9)).pack(side="left")
    pub_entry = tk.Entry(row1, textvariable=pub_var, bg="#041222", fg=CYAN, insertbackground=CYAN, width=48, relief="flat")
    pub_entry.pack(side="left", padx=8)

    def regen():
        new_id = generate_node_identity("POSTE-GABX")
        priv_var.set(new_id.private_key_b64)
        pub_var.set(new_id.public_key_b64)
        fp_var.set(f"Empreinte souveraine : {new_id.fingerprint}")

    tk.Button(row1, text="Nouvelles clés", command=regen, bg="#0b2947", fg=CYAN, relief="flat", cursor="hand2").pack(side="left")
    tk.Label(id_frame, textvariable=fp_var, bg=CARD, fg=MUTED, font=("Consolas", 9)).pack(anchor="w", pady=(4, 0))

    # Chiffrement d'un message
    enc_frame = tk.LabelFrame(win, text=" 2. Chiffrer un message pour un destinataire ", bg=CARD, fg=CYAN, font=("Segoe UI", 9, "bold"), padx=10, pady=8)
    enc_frame.pack(fill="x", padx=14, pady=6)

    peer_row = tk.Frame(enc_frame, bg=CARD)
    peer_row.pack(fill="x", pady=2)
    tk.Label(peer_row, text="Clé publique du destinataire :", bg=CARD, fg=TEXT, font=("Segoe UI", 9)).pack(side="left")
    peer_entry = tk.Entry(peer_row, bg="#041222", fg=TEXT, insertbackground=CYAN, width=52, relief="flat")
    peer_entry.insert(0, pub_var.get())  # Pré-rempli avec sa propre clé pour test immédiat
    peer_entry.pack(side="left", padx=8)

    msg_in = tk.Text(enc_frame, height=3, bg="#041222", fg=TEXT, insertbackground=CYAN, relief="flat", font=("Segoe UI", 9))
    msg_in.insert("1.0", "Transmission confidentielle GABX TECHNOLOGY — Protocole GNX-01.")
    msg_in.pack(fill="x", pady=6)

    pkt_box = tk.Text(win, height=8, bg="#041222", fg="#6ef79f", insertbackground=CYAN, relief="flat", font=("Consolas", 9))
    pkt_box.pack(fill="both", expand=True, padx=14, pady=6)

    btn_bar = tk.Frame(win, bg=BG)
    btn_bar.pack(fill="x", padx=14, pady=(0, 12))

    def do_seal():
        try:
            pkt = seal_packet("GABX-NODE", priv_var.get(), peer_entry.get().strip(), msg_in.get("1.0", "end").strip())
            pkt_box.delete("1.0", "end")
            pkt_box.insert("1.0", pkt)
        except Exception as exc:
            messagebox.showerror("Erreur chiffrement", str(exc), parent=win)

    def do_open():
        try:
            res = open_packet(priv_var.get(), pkt_box.get("1.0", "end").strip())
            messagebox.showinfo(
                "Paquet vérifié & déchiffré",
                f"Expéditeur : {res['sender']}\nIntégrité : {res['integrity']}\n\nMessage :\n{res['plaintext']}",
                parent=win,
            )
        except Exception as exc:
            messagebox.showerror("Échec vérification / déchiffrement", str(exc), parent=win)

    tk.Button(btn_bar, text="🔒 Sceller & Chiffrer le paquet", command=do_seal, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=(0, 8))
    tk.Button(btn_bar, text="🔓 Vérifier & Déchiffrer le paquet", command=do_open, bg="#0b2947", fg="#35d9a5", font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left")


def open_blockchain_ledger_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.title("GNX-01 | Registre Blockchain d'Intégrité (gnx_hash)")
    win.geometry("780x580")
    win.configure(bg=BG)

    ledger = GNXIntegrityLedger()

    tk.Label(win, text="COUCHE BLOCKCHAIN & REGISTRE D'INTÉGRITÉ GNX-01", bg=BG, fg=CYAN, font=("Segoe UI", 13, "bold")).pack(pady=(12, 2))
    tk.Label(win, text="Chaînage cryptographique immuable des empreintes gnx_hash et horodatage souverain", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(0, 10))

    log_box = tk.Text(win, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9))
    log_box.pack(fill="both", expand=True, padx=14, pady=6)

    def refresh_ledger():
        log_box.delete("1.0", "end")
        valid, summary = ledger.verify_chain()
        log_box.insert("end", f"STATUT DE LA CHAÎNE : {summary}\n" + "=" * 78 + "\n\n")
        for b in reversed(ledger.chain):
            log_box.insert(
                "end",
                f"BLOC #{b.index}  |  {b.timestamp}  |  {b.event_type}\n"
                f"  Fichier     : {b.file_name} (Opérateur : {b.operator})\n"
                f"  gnx_hash    : {b.file_gnx_hash}\n"
                f"  Précédent   : {b.previous_hash[:32]}...\n"
                f"  Hash Bloc   : {b.block_hash}\n" + "-" * 78 + "\n",
            )

    def anchor_file():
        path = filedialog.askopenfilename(title="Sélectionner un fichier à ancrer dans la blockchain GNX-01", parent=win)
        if not path:
            return
        try:
            blk = ledger.record_file_proof(path, event_type="DOCUMENT_SEAL", operator="GABX-ADMIN")
            refresh_ledger()
            messagebox.showinfo("Preuve ancrée", f"Fichier ancré dans le Bloc #{blk.index}\nEmpreinte gnx_hash :\n{blk.file_gnx_hash}", parent=win)
        except Exception as exc:
            messagebox.showerror("Erreur Blockchain", str(exc), parent=win)

    def verify_now():
        ok, msg = ledger.verify_chain()
        if ok:
            messagebox.showinfo("Audit d'intégrité réussi", msg, parent=win)
        else:
            messagebox.showerror("Alerte corruption", msg, parent=win)

    bar = tk.Frame(win, bg=BG)
    bar.pack(fill="x", padx=14, pady=(4, 12))
    tk.Button(bar, text="⛓ Ancrer la preuve d'un fichier", command=anchor_file, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left", padx=(0, 8))
    tk.Button(bar, text="✓ Vérifier toute la chaîne", command=verify_now, bg="#0b2947", fg="#35d9a5", font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2").pack(side="left")

    refresh_ledger()
