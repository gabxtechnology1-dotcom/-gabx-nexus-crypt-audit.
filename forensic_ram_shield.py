from __future__ import annotations
import ctypes, os
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox

BG, CARD, CYAN, TEXT, GREEN, RED, GOLD = "#04101f", "#08203a", "#55eee4", "#eef6fc", "#35d9a5", "#ff647c", "#f3bd36"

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

class SecureRAMVault:
    """Alloue, verrouille en RAM physique (VirtualLock) et purge sans trace."""
    def __init__(self, size: int = 4096) -> None:
        self.size = size
        self.buf = ctypes.create_string_buffer(size)
        self.addr = ctypes.addressof(self.buf)
        self.locked = False

    def lock_secret(self, secret: bytes) -> bool:
        ctypes.memset(self.addr, 0, self.size)
        data = secret[:self.size]
        ctypes.memmove(self.addr, data, len(data))
        try:
            res = ctypes.windll.kernel32.VirtualLock(ctypes.c_void_p(self.addr), ctypes.c_size_t(self.size))
            self.locked = bool(res)
        except Exception:
            self.locked = False
        return self.locked

    def zero_wipe(self) -> None:
        ctypes.memset(self.addr, 0xFF, self.size)
        ctypes.memset(self.addr, 0x00, self.size)
        if self.locked:
            try:
                ctypes.windll.kernel32.VirtualUnlock(ctypes.c_void_p(self.addr), ctypes.c_size_t(self.size))
            except Exception:
                pass
            self.locked = False

def secure_shred_file(target: Path, passes: int = 3) -> None:
    """Écrase un fichier en 3 passes (0x00, 0xFF, CSPRNG), renomme et supprime."""
    size = target.stat().st_size
    with open(target, "r+b", buffering=0) as f:
        for p in range(passes):
            f.seek(0)
            rem = size
            while rem > 0:
                chunk_len = min(65536, rem)
                if p == 0:
                    block = b"\x00" * chunk_len
                elif p == 1:
                    block = b"\xff" * chunk_len
                else:
                    block = os.urandom(chunk_len)
                f.write(block)
                rem -= chunk_len
            f.flush()
            os.fsync(f.fileno())
    obfuscated = target.with_name(os.urandom(12).hex() + ".tmp")
    target.rename(obfuscated)
    obfuscated.unlink()

def open_forensic_ram_window(parent: tk.Misc) -> None:
    win = tk.Toplevel(parent)
    win.geometry("750x520")
    win.configure(bg=BG)
    vault = SecureRAMVault(4096)

    lbl_title = tk.Label(win, bg=BG, fg=CYAN, font=("Segoe UI", 12, "bold")); lbl_title.pack(pady=(12, 2))
    lbl_sub = tk.Label(win, bg=BG, fg=GOLD, font=("Segoe UI", 9, "bold")); lbl_sub.pack(pady=(0, 8))

    f1 = tk.Frame(win, bg=CARD, padx=12, pady=10); f1.pack(fill="x", padx=16, pady=4)
    lbl_ram = tk.Label(f1, bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")); lbl_ram.pack(anchor="w")
    ram_status = tk.Label(f1, bg=CARD, fg=GREEN, font=("Consolas", 9)); ram_status.pack(anchor="w", pady=(4, 6))
    rbar = tk.Frame(f1, bg=CARD); rbar.pack(anchor="w")
    btn_lock = tk.Button(rbar, bg="#0b2947", fg=CYAN, font=("Segoe UI", 9, "bold"), padx=10, pady=5, relief="flat", cursor="hand2"); btn_lock.pack(side="left", padx=(0, 6))
    btn_wipe = tk.Button(rbar, bg="#3a1220", fg="#ff7b8e", font=("Segoe UI", 9, "bold"), padx=10, pady=5, relief="flat", cursor="hand2"); btn_wipe.pack(side="left")

    f2 = tk.Frame(win, bg=CARD, padx=12, pady=10); f2.pack(fill="x", padx=16, pady=6)
    lbl_shred = tk.Label(f2, bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")); lbl_shred.pack(anchor="w")
    shred_var = tk.StringVar()
    srow = tk.Frame(f2, bg=CARD); srow.pack(fill="x", pady=(4, 6))
    tk.Entry(srow, textvariable=shred_var, bg="#041222", fg=TEXT, relief="flat", font=("Consolas", 9)).pack(side="left", fill="x", expand=True)
    btn_browse = tk.Button(srow, bg="#0b2947", fg=CYAN, relief="flat", padx=10, command=lambda: shred_var.set(filedialog.askopenfilename(parent=win) or shred_var.get())); btn_browse.pack(side="left", padx=(8, 0))
    btn_shred = tk.Button(f2, bg="#4a1020", fg=RED, font=("Segoe UI", 9, "bold"), padx=12, pady=6, relief="flat", cursor="hand2"); btn_shred.pack(anchor="w")

    log_box = tk.Text(win, height=7, bg="#041222", fg=GREEN, relief="flat", font=("Consolas", 9), wrap="word", padx=10, pady=8)
    log_box.pack(fill="both", expand=True, padx=16, pady=(4, 12))

    last_lang = [None]
    def sync_lang(init: bool = False) -> None:
        if not win.winfo_exists(): return
        en = _is_en(parent)
        if en != last_lang[0]:
            last_lang[0] = en
            win.title("GNX Anti-Forensic & RAM Locking Shield" if en else "Bouclier Anti-Forensique & Verrouillage RAM GNX")
            lbl_title.configure(text="ANTI-FORENSIC PROTECTION & PHYSICAL RAM LOCKING" if en else "PROTECTION ANTI-FORENSIQUE & VERROUILLAGE RAM PHYSIQUE")
            lbl_sub.configure(text="Prevents pagefile.sys swap leaks (VirtualLock) & performs 3-pass DoD disk shredding" if en else "Empêche la fuite des clés dans le swap (VirtualLock) & destruction disque 3 passes")
            lbl_ram.configure(text="1. Ephemeral Key Memory Vault (4,096 bytes locked in physical RAM):" if en else "1. Coffre-fort Mémoire Éphémère (4 096 octets verrouillés en RAM physique) :")
            btn_lock.configure(text="🔒 Lock Ephemeral Key in RAM" if en else "🔒 Verrouiller Clé en RAM")
            btn_wipe.configure(text="🧹 Zero-Wipe Memory Buffer" if en else "🧹 Purger la Mémoire (Zero-Wipe)")
            lbl_shred.configure(text="2. Anti-Forensic 3-Pass File Shredder (0x00 → 0xFF → CSPRNG + MFT Rename):" if en else "2. Broyeur Anti-Forensique 3 Passes (0x00 → 0xFF → CSPRNG + Renommage MFT) :")
            btn_browse.configure(text="Browse..." if en else "Parcourir...")
            btn_shred.configure(text="🔥 Destroy File Permanently (3 Passes)" if en else "🔥 Détruire Définitivement (3 Passes)")
            st = (f"Address: 0x{vault.addr:X} | Physical Lock: {'ACTIVE ✓' if vault.locked else 'STANDBY'}" if en else f"Adresse : 0x{vault.addr:X} | Verrouillage Physique : {'ACTIF ✓' if vault.locked else 'EN VEILLE'}")
            ram_status.configure(text=st)
            if init:
                log_box.delete("1.0", "end")
                log_box.insert("1.0", "Anti-forensic subsystem ready. Keys locked in RAM never touch disk swap.\n" if en else "Sous-système anti-forensique prêt. Les clés verrouillées en RAM ne touchent jamais le disque.\n")
        win.after(250, sync_lang)

    def do_lock():
        en = _is_en(parent)
        ok = vault.lock_secret(os.urandom(64))
        last_lang[0] = None; sync_lang(False)
        log_box.insert("end", ("\n[RAM] 64-byte master key generated & locked in physical RAM (VirtualLock=" + str(ok) + ") ✓\n" if en else "\n[RAM] Clé maître 64 octets générée et verrouillée en RAM physique (VirtualLock=" + str(ok) + ") ✓\n"))
        log_box.see("end")

    def do_wipe():
        en = _is_en(parent)
        vault.zero_wipe()
        last_lang[0] = None; sync_lang(False)
        log_box.insert("end", ("\n[WIPE] Memory buffer overwritten with 0xFF / 0x00 and unlocked ✓\n" if en else "\n[PURGE] Tampon mémoire écrasé par 0xFF / 0x00 et déverrouillé ✓\n"))
        log_box.see("end")

    def do_shred():
        en = _is_en(parent)
        p = Path(shred_var.get().strip())
        if not p.is_file():
            messagebox.showwarning("GNX Anti-Forensic", "Select a valid file first." if en else "Sélectionnez d'abord un fichier valide.", parent=win)
            return
        if not messagebox.askyesno("GNX Anti-Forensic", f"Permanently destroy '{p.name}'? This cannot be undone." if en else f"Détruire définitivement « {p.name} » ? Cette action est irréversible.", parent=win):
            return
        try:
            secure_shred_file(p, 3)
            shred_var.set("")
            log_box.insert("end", (f"\n[SHRED] '{p.name}' overwritten (3 passes), MFT-obfuscated and erased ✓\n" if en else f"\n[BROYAGE] « {p.name} » écrasé (3 passes), obfusqué MFT et effacé ✓\n"))
            log_box.see("end")
        except Exception as exc:
            messagebox.showerror("GNX Anti-Forensic", str(exc), parent=win)

    btn_lock.configure(command=do_lock)
    btn_wipe.configure(command=do_wipe)
    btn_shred.configure(command=do_shred)
    win.protocol("WM_DELETE_WINDOW", lambda: [vault.zero_wipe(), win.destroy()])
    sync_lang(init=True)
