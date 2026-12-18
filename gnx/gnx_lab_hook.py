from __future__ import annotations
import tkinter as tk
from tkinter import messagebox
from gnx.gnx_security_lab_ui import open_security_module_window

MODULES = ("GNX-CC", "GNX-IC", "GNX-AC", "GNX-SC", "GNX-PC")

def install_security_lab_hook(root: tk.Misc) -> None:
    orig_showinfo = messagebox.showinfo

    def routed_showinfo(title=None, message=None, **options):
        t_str = str(title or "")
        for mod in MODULES:
            if mod in t_str:
                parent = options.get("parent") or root
                open_security_module_window(parent, mod)
                return "ok"
        return orig_showinfo(title, message, **options)

    messagebox.showinfo = routed_showinfo
