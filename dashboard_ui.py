from gnx_hardening_guard import install_crypto_hygiene_guard
from forensic_ram_shield import open_forensic_ram_window
from pq_hybrid_comms import open_pq_hybrid_window
from active_shield_audit import open_active_audit_window
from cascade_shield import open_cascade_window
from gnx.gnx_p1600_ui import open_gnx_p1600_window
from gnx.gnx_results_viewer import open_single_result_detail, open_all_results_verification, clear_all_results
from gnx.gnx_campaign_pdf import run_full_campaign_ui, export_full_pdf_report
from gnx.gnx_settings_about_ui import open_settings_window, open_about_window
from gnx.gnx_lab_hook import install_security_lab_hook
from gnx.gnx_security_lab_ui import open_security_module_window
from gnx.gnx_primitives_ui import open_kdf_window, open_mac_window, open_aead_window
from gnx.gnx_i18n import GNXTranslator
from gnx.gnx_extensions_ui import open_secure_comms_window, open_blockchain_ledger_window
"""Dashboard GNX-P1600 inspired by the supplied GABX reference mockup."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import json

BG="#030d1b"; PANEL="#071a2d"; PANEL2="#0b2340"; BORDER="#14558a"
TEXT="#eef7ff"; MUTED="#a9c0d8"; CYAN="#20baff"; GREEN="#20d66b"
PURPLE="#8a6cff"; GOLD="#f3bd36"; RED="#ff5368"


def build_dashboard(self):
    try: self.root.iconbitmap(str(Path(__file__).resolve().parent / 'assets' / 'gabx_logo_green.ico'))
    except Exception: pass
    install_crypto_hygiene_guard()
    import ctypes as _ct
    def _apply_dwm_dark(win_obj):
        if not win_obj.winfo_exists(): return
        for hwnd in {win_obj.winfo_id(), _ct.windll.user32.GetParent(win_obj.winfo_id()), _ct.windll.user32.GetAncestor(win_obj.winfo_id(), 2)}:
            if not hwnd: continue
            for attr in (20, 19):
                try: _ct.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, _ct.byref(_ct.c_int(1)), 4)
                except Exception: pass
            try: _ct.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, _ct.byref(_ct.c_int(0x001f1004)), 4)
            except Exception: pass
            try: _ct.windll.dwmapi.DwmSetWindowAttribute(hwnd, 36, _ct.byref(_ct.c_int(0x00fcf6ee)), 4)
            except Exception: pass
            _ct.windll.user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x0027); _ct.windll.user32.SendMessageW(hwnd, 0x0086, 1, 0)
    for _t in (150, 600): self.root.after(_t, lambda: _apply_dwm_dark(self.root))
    self.root.bind_class("Toplevel", "<Map>", lambda e: _apply_dwm_dark(e.widget) if isinstance(e.widget, tk.Toplevel) else None)


    
    self.root._gnx_app = self
    install_security_lab_hook(self.root)
    root=self.root
    root.title("GABX NEXUS-CRYPT | GNX-P1600 v2.1 — Cryptographic Engine & Security Laboratory")
    root.configure(bg=BG)
    # Adapt the fenêtre à la résolution disponible pour éviter que la navigation
    # et les panneaux inférieurs soient coupés sur les écrans 1366x768 / 1600x858.
    sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
    win_w, win_h = max(1100, sw - 24), max(650, sh - 72)
    root.geometry(f"{win_w}x{win_h}+0+0")
    root.minsize(1100, 650)
    root.grid_rowconfigure(1,weight=1); root.grid_columnconfigure(1,weight=1)
    style=ttk.Style(root)
    try: style.theme_use("clam")
    except Exception: pass
    style.configure("GNX.Horizontal.TProgressbar",troughcolor="#061323",background=CYAN,bordercolor=BORDER,lightcolor=CYAN,darkcolor=CYAN)
    style.configure("GNX.Treeview",background="#06182a",fieldbackground="#06182a",foreground=TEXT,rowheight=23,borderwidth=0,font=("Segoe UI",9))
    style.configure("GNX.Treeview.Heading",background="#102c49",foreground=TEXT,relief="flat",font=("Segoe UI",9,"bold"))
    self.action_buttons=[]
    self.crypto_busy=False; self.crypto_window=None
    self.history_var=tk.BooleanVar(value=False)
    # Header
    header=tk.Frame(root,bg="#04101f",highlightbackground=BORDER,highlightthickness=1)
    header.grid(row=0,column=0,columnspan=2,sticky="ew")
    header.grid_columnconfigure(2,weight=1)
    logo=tk.Canvas(header,width=58,height=58,bg="#04101f",highlightthickness=0)
    logo.grid(row=0,column=0,padx=(13,4),pady=4)
    # Official GABX G-mark: same silhouette as the supplied reference, recolored green.
    logo_path=Path(__file__).resolve().parent/"assets"/"gabx_logo_green.png"
    try:
        raw_logo=tk.PhotoImage(file=str(logo_path))
        # Le fichier source est vertical (224x272) : le dessiner brut dans un
        # Canvas 48x48 le rognait et ne laissait qu’un bloc vert.
        self.gabx_logo_photo=raw_logo.subsample(5,5)
        logo.create_image(29,29,image=self.gabx_logo_photo,anchor="center")
        # Reuse the same mark as the native Windows title-bar icon.
        self.gabx_window_icon=self.gabx_logo_photo
        root.iconphoto(True,self.gabx_window_icon)
    except Exception:
        logo.create_arc(5,5,43,43,start=35,extent=285,style="arc",outline=GREEN,width=5)
        logo.create_line(13,32,25,13,37,32,fill=GREEN,width=4,smooth=True)
    tk.Label(header,text="GABX NEXUS-CRYPT",bg="#04101f",fg=TEXT,font=("Segoe UI",19,"bold")).grid(row=0,column=1,padx=4,pady=7,sticky="w")
    center=tk.Frame(header,bg="#04101f"); center.place(relx=0.5,rely=0.5,anchor="center")
    tk.Label(center,text="GNX-P1600 v2.1",bg="#04101f",fg=TEXT,font=("Segoe UI",22,"bold")).pack()
    tk.Label(center,text="Cryptographic Engine & Security Laboratory",bg="#04101f",fg=MUTED,font=("Segoe UI",9)).pack()
    tk.Label(header,text="v0.12.0  •  GABX TECHNOLOGY",bg="#04101f",fg=CYAN,font=("Segoe UI",10,"bold")).grid(row=0,column=3,padx=14)
    self.translator=GNXTranslator(root)
    lang_btn=tk.Button(header,text="EN",bg="#0b2947",fg=CYAN,activebackground=CYAN,activeforeground="#04101f",font=("Segoe UI",9,"bold"),padx=10,pady=3,relief="flat",cursor="hand2")
    lang_btn.configure(command=lambda:self.translator.toggle(lang_btn))
    lang_btn.grid(row=0,column=4,padx=(0,14))
    # Sidebar
    side=tk.Frame(root,bg="#041222",width=230,highlightbackground=BORDER,highlightthickness=1); side.grid(row=1,column=0,sticky="nsw"); side.grid_propagate(False)
    tk.Label(side,text="NAVIGATION",bg="#041222",fg="#4dcaff",font=("Segoe UI",9,"bold")).pack(anchor="w",padx=12,pady=(5,2))
    nav_canvas = tk.Canvas(side, bg="#041222", highlightthickness=0, bd=0)
    nav_scroll = ttk.Scrollbar(side, orient="vertical", command=nav_canvas.yview)
    nav_frame = tk.Frame(nav_canvas, bg="#041222")
    nav_frame.bind("<Configure>", lambda _e: nav_canvas.configure(scrollregion=nav_canvas.bbox("all")))
    nav_win = nav_canvas.create_window((0, 0), window=nav_frame, anchor="nw")
    nav_canvas.bind("<Configure>", lambda e: nav_canvas.itemconfigure(nav_win, width=e.width))
    nav_canvas.configure(yscrollcommand=nav_scroll.set)
    nav_scroll.pack(side="right", fill="y", pady=(0, 6))
    nav_canvas.pack(side="left", fill="both", expand=True, pady=(0, 6))
    def _on_nav_wheel(ev): nav_canvas.yview_scroll(int(-1 * (ev.delta / 120)), "units")
    nav_canvas.bind("<Enter>", lambda _e: nav_canvas.bind_all("<MouseWheel>", _on_nav_wheel))
    nav_canvas.bind("<Leave>", lambda _e: nav_canvas.unbind_all("<MouseWheel>"))
    nav_items=[
        ("⌂","Tableau de bord",self.show_dashboard,CYAN),
        ("⬡","GNX-P1600",lambda:open_gnx_p1600_window(self.root),"#48baff"),
        ("🔒","Chiffrement / Déchiffrement",lambda:self.pick_file_action("encrypt"),"#35d9a5"),
        ("☰","Triple Cascade",lambda:open_cascade_window(self.root),"#55eee4"),
        ("◉","Auto-Audit Actif",lambda:open_active_audit_window(self.root),"#35d9a5"),
        ("#","GNX-HASH",lambda:self.pick_file_action("hash"),GOLD),
        ("⚿","GNX-KDF",lambda:open_kdf_window(self.root),PURPLE),
        ("🛡","GNX-MAC",lambda:open_mac_window(self.root),GREEN),
        ("▱","GNX-AEAD",lambda:open_aead_window(self.root),"#42d8ff"),
        ("⚗","GNX Security Lab",self.open_cryptanalysis_center,PURPLE),
        ("⇄","Comms Sécurisées",lambda:open_secure_comms_window(self.root),"#35d9a5"),
        ("\u269b","Hybride PQ",lambda:open_pq_hybrid_window(self.root),"#f3bd36"),
        ("⛓","Registre Blockchain",lambda:open_blockchain_ledger_window(self.root),CYAN),
        ("▤","Résultats & Rapports",self.open_crypto_reports,CYAN),
        ("\ud83d\udd25","Anti-Forensique",lambda:open_forensic_ram_window(self.root),"#ff647c"),
        ("⚙","Configuration",lambda:open_settings_window(self.root),GOLD),
        ("ⓘ","À propos",lambda:open_about_window(self.root),"#8faecb")]
    self.nav_buttons=[]
    for symbol,label,cmd,icolor in nav_items:
        tile=tk.Frame(nav_frame,bg="#08203a",highlightbackground="#174c78",highlightthickness=1)
        tile.pack(fill="x",padx=6,pady=1)
        b=tk.Button(tile,text=symbol,command=cmd,bg="#0b2947",fg=icolor,activebackground="#07549a",activeforeground="white",relief="flat",font=("Segoe UI Symbol",14,"bold"),width=3,pady=0,cursor="hand2")
        b.pack(side="left",padx=(3,7),pady=1)
        t=tk.Button(tile,text=label,command=cmd,bg="#08203a",fg=TEXT,activebackground="#07549a",activeforeground="white",relief="flat",anchor="w",font=("Segoe UI",9,"bold"),padx=3,pady=3,cursor="hand2")
        t.pack(side="left",fill="x",expand=True,padx=(0,5))
        self.nav_buttons.append((tile,b,t))
    tk.Label(nav_frame,text="GABX TECHNOLOGY",bg="#041222",fg="#4e779c",font=("Segoe UI",8,"bold")).pack(side="bottom",pady=4)
    # Main workspace
    main=tk.Frame(root,bg=BG); main.grid(row=1,column=1,sticky="nsew",padx=6,pady=4)
    main.grid_columnconfigure(0,weight=1,uniform="dashboard_columns")
    main.grid_columnconfigure(1,weight=1,uniform="dashboard_columns")
    # Trois bandes clairement dimensionnées : moteur, actions/laboratoire, résultats.
    # Les minsize évitent que les deux rangées de cartes soient rognées.
    main.grid_rowconfigure(1,weight=5,minsize=225)
    main.grid_rowconfigure(2,weight=3,minsize=184)
    main.grid_rowconfigure(3,weight=3,minsize=145)
    # Compact title strip, matching the reference dashboard layout.
    titlebar=tk.Frame(main,bg="#061a2d",highlightbackground=BORDER,highlightthickness=1)
    titlebar.grid(row=0,column=0,columnspan=2,sticky="ew",padx=4,pady=(0,2))
    tk.Label(titlebar,text="Tableau de bord — GNX-P1600 v2.1",bg="#061a2d",fg=TEXT,font=("Segoe UI",16,"bold"),anchor="w").pack(side="left",padx=12,pady=4)
    tk.Label(titlebar,text="GABX NEXUS-CRYPT   |   v2.1",bg="#061a2d",fg=CYAN,font=("Segoe UI",8,"bold")).pack(side="right",padx=12)
    # top status panel
    state=self.card(main,"État du moteur cryptographique",1,0)
    state.grid_columnconfigure(0,weight=1); state.grid_columnconfigure(1,weight=2)
    # Restore the GNX-P1600 processor visual to its original position.
    # The activity graph remains in the free area under the parameter list.
    chip_path=Path(__file__).resolve().parent/"assets"/"gnx_p1600_glow.png"
    try:
        chip_raw=tk.PhotoImage(file=str(chip_path))
        # Source image is 520x400; 2x downsampling gives a crisp 260x200 chip.
        self.gnx_chip_photo=chip_raw.subsample(2,2)
        chip_box=tk.Frame(state,bg="#020d1c",highlightbackground="#14558a",highlightthickness=1)
        chip_box.grid(row=1,column=0,rowspan=5,sticky="nsew",padx=(9,5),pady=6)
        tk.Label(chip_box,image=self.gnx_chip_photo,bg="#020d1c",borderwidth=0).pack(expand=True,fill="both",padx=4,pady=4)
    except Exception as exc:
        chip_box=tk.Frame(state,bg="#020d1c",highlightbackground="#14558a",highlightthickness=1)
        chip_box.grid(row=1,column=0,rowspan=5,sticky="nsew",padx=(9,5),pady=6)
        tk.Label(chip_box,text="GNX\nP1600",bg="#020d1c",fg=CYAN,font=("Segoe UI",22,"bold")).pack(expand=True)
    # Shield badge on the engine status area.
    shield=tk.Canvas(state,width=72,height=78,bg=PANEL,highlightthickness=0)
    shield.grid(row=1,column=2,rowspan=2,padx=(0,8),pady=5)
    # Green validation shield, with a clearly visible, correctly proportioned tick.
    shield.create_polygon(36,4,65,15,61,45,36,72,11,45,7,15,
                         fill="#063c39",outline="#20e879",width=3)
    # Draw the check as two crisp strokes (not a curved/smoothed mark).
    shield.create_line(21,39,32,50,53,27,fill="#39ff91",width=6,
                       capstyle="round",joinstyle="round")
    checks=["GNX-P1600 v2.1 : référence chargée","Permutation : fonctions directe et inverse disponibles","S-box GF(2^5) : 32 entrées","Constantes de tour : 16 tours définis","Code : moteur de référence intégré"]
    for i,t in enumerate(checks):
        line=tk.Frame(state,bg=PANEL); line.grid(row=i+1,column=1,sticky="ew",padx=6,pady=1)
        tk.Label(line,text="✓",bg="#06452f",fg=GREEN,font=("Segoe UI",15,"bold"),width=2).pack(side="left",padx=(0,8))
        status_text=tk.Label(line,text=t,bg=PANEL,fg=TEXT,
                             font=("Segoe UI",9 if i==1 else 10,"bold" if i==0 else "normal"),
                             anchor="w",justify="left",wraplength=300)
        status_text.pack(side="left",fill="x",expand=True)
        line.bind("<Configure>",lambda event,w=status_text:w.configure(wraplength=max(170,event.width-42)))
    params=self.card(main,"Paramètres de GNX-P1600 v2.1",1,1)
    rows=[("Taille de l'état","1 600 bits (25 × 64 bits)"),("Nombre de tours","16"),("S-box","GF(2^5) (5 bits → 5 bits)"),("Permutation","25 mots (mélange & diffusion)"),("Fonctions","Permutation / permutation inverse"),("Degré algébrique","À caractériser expérimentalement")]
    for i,(a,b) in enumerate(rows):
        tk.Label(params,text=a,bg="#081b2e",fg=MUTED,anchor="w",padx=8,pady=4).grid(row=i+1,column=0,sticky="ew",padx=(10,0),pady=1)
        tk.Label(params,text=b,bg="#081b2e",fg=TEXT,anchor="w",padx=8,pady=4).grid(row=i+1,column=1,sticky="ew",padx=(0,10),pady=1)
    # La carte paramètres est divisée en deux zones : tableau à gauche,
    # activité cryptographique en haut à droite, dans le même encadré.
    params.grid_columnconfigure(0,weight=2,uniform="param_cols")
    params.grid_columnconfigure(1,weight=3,uniform="param_cols")
    params.grid_columnconfigure(2,weight=4,uniform="param_cols")
    activity=tk.Frame(params,bg="#020d1c",highlightbackground="#14558a",highlightthickness=1)
    activity.grid(row=1,column=2,rowspan=len(rows),sticky="nsew",padx=(7,10),pady=(4,7))
    activity.grid_columnconfigure(0,weight=1); activity.grid_rowconfigure(1,weight=1)
    tk.Label(activity,text="Activité cryptographique",bg="#020d1c",fg=CYAN,
             font=("Segoe UI",9,"bold")).grid(row=0,column=0,sticky="w",padx=8,pady=(6,0))
    tk.Label(activity,text="CPU / RAM · charge système mesurée",bg="#020d1c",fg=MUTED,
             font=("Segoe UI",7)).grid(row=0,column=0,sticky="w",padx=8,pady=(1,0))
    self.performance_canvas=tk.Canvas(activity,bg="#020d1c",highlightthickness=0,height=104)
    self.performance_canvas.grid(row=1,column=0,sticky="nsew",padx=5,pady=(3,6))
    self.performance_cpu=[]; self.performance_ram=[]
    self.performance_canvas.bind("<Configure>",lambda _e:self.draw_performance_chart())
    self.draw_performance_chart()
    # actions / laboratory
    quick=self.card(main,"Actions rapides",2,0); quick.grid_columnconfigure((0,1,2),weight=1,uniform="quick_cols")
    quick.grid_rowconfigure(1,weight=1,uniform="quick_rows"); quick.grid_rowconfigure(2,weight=1,uniform="quick_rows")
    quick.configure(height=184); quick.grid_propagate(False)
    actions=[("🔒  Chiffrer",lambda:self.pick_file_action("encrypt")),("🔓  Déchiffrer",lambda:self.pick_file_action("decrypt")),("＃  Hasher",lambda:self.pick_file_action("hash")),("⚿  Dériver une clé",lambda:open_kdf_window(self.root)),("🛡  Calculer un MAC",lambda:open_mac_window(self.root)),("▱  AEAD",lambda:open_aead_window(self.root))]
    for i,(t,c) in enumerate(actions): self.big_button(quick,t,c,i//3,i%3)
    lab=self.card(main,"GNX Cryptographic Security Lab",2,1); lab.grid_columnconfigure((0,1,2,3),weight=1,uniform="lab_cols")
    lab.grid_rowconfigure(1,weight=1,uniform="lab_rows"); lab.grid_rowconfigure(2,weight=1,uniform="lab_rows")
    lab.configure(height=184); lab.grid_propagate(False)
    lab_items=[("✣  GNX-DC","Analyse différentielle","differential",PURPLE),("▥  GNX-LC","Cryptanalyse linéaire","linear",CYAN),("Σ  GNX-AC","Cryptanalyse algébrique","",GOLD),("◎  GNX-CC","Analyse des collisions","",RED),("⌕  GNX-PC","Analyse des préimages","",GREEN),("ϟ  GNX-DIFF","Diffusion & avalanche","avalanche",CYAN),("⌘  GNX-SC","Analyse structurelle","",CYAN),("▦  GNX-IC","Cryptanalyse intégrale","",PURPLE)]
    for i,(code,desc,key,color) in enumerate(lab_items):
        cmd=(lambda k=key:self.start_dashboard_analysis(k)) if key else (lambda c=code:self.show_info(c,"Ce moteur n'est pas encore implémenté. Il sera activé dans une prochaine version ; aucun résultat fictif n'est affiché."))
        self.big_button(lab,code+"\n"+desc,cmd,i//4,i%4,color)
    # bottom results and log
    results=self.card(main,"Derniers résultats",3,0); results.grid_columnconfigure(0,weight=1)
    tk.Button(results,text="🔍 Vérifier les résultats",command=lambda:open_all_results_verification(self),bg="#0b2947",fg=CYAN,activebackground="#174c78",activeforeground="white",font=("Segoe UI",8,"bold"),padx=8,pady=2,relief="flat",cursor="hand2").place(relx=1.0,x=-10,y=6,anchor="ne")
    tk.Button(results,text="🗑 Effacer",command=lambda:clear_all_results(self),bg="#3a1220",fg="#ff7b8e",activebackground="#5c1d33",activeforeground="white",font=("Segoe UI",8,"bold"),padx=8,pady=2,relief="flat",cursor="hand2").place(relx=1.0,x=-155,y=6,anchor="ne")
    self.results_tree=ttk.Treeview(results,columns=("test","samples","result","details"),show="headings",height=4,style="GNX.Treeview")
    self.results_tree.tag_configure("measured",foreground="#48d995")
    self.results_tree.tag_configure("review",foreground="#f3bd36")
    self.results_tree.tag_configure("error",foreground="#ff647c")
    for col,label,w in [("test","Test",150),("samples","Échantillons",105),("result","Résultat",100),("details","Détails",180)]: self.results_tree.heading(col,text=label); self.results_tree.column(col,width=w,anchor="w")
    results.grid_rowconfigure(1,weight=1)
    self.results_tree.grid(row=1,column=0,sticky="nsew",padx=7,pady=5)
    self.history_tree=ttk.Treeview(results,columns=("date","action","file"),show="headings",height=1,style="GNX.Treeview")
    for col,label in [("date","Date"),("action","Action"),("file","Fichier")]: self.history_tree.heading(col,text=label)
    # Hidden-compatible volume widgets used by legacy methods
    self.volume_combo=ttk.Combobox(main,state="readonly"); self.volume_var=tk.StringVar(); self.volume_detail_var=tk.StringVar(value="Aucun support sélectionné")
    self.storage_details=tk.Label(main,textvariable=self.volume_detail_var,bg=BG,fg=MUTED)
    log=self.card(main,"Journal d'exécution",3,1)
    self.dashboard_log=tk.Text(log,bg="#041323",fg="#d9edff",insertbackground=TEXT,relief="flat",font=("Consolas",9),height=6,wrap="word")
    log.grid_rowconfigure(1,weight=1); log.grid_columnconfigure(0,weight=1)
    self.dashboard_log.grid(row=1,column=0,sticky="nsew",padx=7,pady=5)
    self.dashboard_log.insert("end","[GNX] Interface GNX-P1600 v2.1 initialisée.\n[GNX] Référence chargée dans le laboratoire.\n[GNX] Mesures de cryptanalyse synchronisées avec le tableau des résultats.\n")
    # footer / operation widgets
    footer=tk.Frame(root,bg="#04101f",highlightbackground=BORDER,highlightthickness=1); footer.grid(row=2,column=0,columnspan=2,sticky="ew")
    tk.Button(footer,text="▶ Lancer une campagne",command=lambda:run_full_campaign_ui(self),bg="#0b5ea8",fg="white",activebackground="#1275cf",activeforeground="white",font=("Segoe UI",8,"bold"),padx=10,pady=4,relief="flat",cursor="hand2").pack(side="right",padx=(6,6),pady=4)
    tk.Button(footer,text="📄 Rapport PDF",command=lambda:export_full_pdf_report(self),bg="#4c2c96",fg="white",activebackground="#673ec4",activeforeground="white",font=("Segoe UI",8,"bold"),padx=10,pady=4,relief="flat",cursor="hand2").pack(side="right",padx=(6,2),pady=4)
    self.status_var=tk.StringVar(value="GNX-P1600 v2.1 prêt")
    self.cpu_var=tk.StringVar(value="CPU : —")
    self.ram_var=tk.StringVar(value="RAM : —")
    self.tests_var=tk.StringVar(value="Tests : 0 en cours")
    tk.Label(footer,text="●",bg="#04101f",fg=GREEN,font=("Segoe UI",12,"bold")).pack(side="left",padx=(15,5),pady=5)
    tk.Label(footer,textvariable=self.status_var,bg="#04101f",fg=TEXT,font=("Segoe UI",9,"bold")).pack(side="left",padx=(0,16))
    tk.Label(footer,text="▦  État : Opérationnel",bg="#04101f",fg=TEXT,font=("Segoe UI",9)).pack(side="left",padx=8)
    tk.Label(footer,textvariable=self.cpu_var,bg="#04101f",fg=MUTED,font=("Segoe UI",9)).pack(side="left",padx=9)
    tk.Label(footer,textvariable=self.ram_var,bg="#04101f",fg=MUTED,font=("Segoe UI",9)).pack(side="left",padx=9)
    tk.Label(footer,textvariable=self.tests_var,bg="#04101f",fg=MUTED,font=("Segoe UI",9)).pack(side="left",padx=9)
    self.progress_text_var=tk.StringVar(value="En attente")
    self.progress_bar=ttk.Progressbar(footer,style="GNX.Horizontal.TProgressbar",mode="determinate",maximum=100,length=140)
    self.progress_bar.pack(side="left",padx=14,pady=8)
    tk.Label(footer,textvariable=self.progress_text_var,bg="#04101f",fg=MUTED,font=("Segoe UI",8)).pack(side="left")
    self.audit_button=tk.Button(root,text="Audit",command=self.run_security_audit); self.audit_button.pack_forget()
    self.refresh_results()
    self.update_system_metrics()


def card(self,parent,title,row,col):
    frame=tk.Frame(parent,bg=PANEL,highlightbackground=BORDER,highlightthickness=1)
    frame.grid(row=row,column=col,sticky="nsew",padx=4,pady=4)
    tk.Label(frame,text=title,bg=PANEL,fg=TEXT,font=("Segoe UI",12,"bold"),anchor="w").grid(row=0,column=0,columnspan=5,sticky="ew",padx=10,pady=(4,2))
    return frame

def big_button(self,parent,text,command,row,col,color=CYAN):
    """Bouton-carte homogène : deux rangées équilibrées, icône, titre et détail."""
    parts=text.split("\n",1)
    first=parts[0].strip()
    desc=parts[1].strip() if len(parts)>1 else ""
    tokens=first.split(None,1)
    symbol=tokens[0] if len(tokens)>1 else "◆"
    label=tokens[1] if len(tokens)>1 else first

    frame=tk.Frame(parent,bg="#0a2340",highlightbackground=color,highlightthickness=1,bd=0)
    # Espacements réguliers entre les cartes : chaque rangée occupe exactement
    # la même hauteur et toutes les cartes remplissent leur colonne.
    frame.grid(row=row+1,column=col,sticky="nsew",padx=6,pady=4,ipadx=0,ipady=0)
    frame.grid_propagate(False)
    frame.grid_columnconfigure(0,weight=1)
    frame.grid_rowconfigure(0,weight=2)
    frame.grid_rowconfigure(1,weight=2)
    if desc:
        frame.grid_rowconfigure(2,weight=3)

    icon=tk.Label(frame,text=symbol,bg="#0a2340",fg=color,
                  font=("Segoe UI Symbol",18 if desc else 19,"bold"))
    icon.grid(row=0,column=0,sticky="s",padx=3,pady=(3,0))
    title=tk.Label(frame,text=label,bg="#0a2340",fg=TEXT,
                   font=("Segoe UI",8,"bold"),wraplength=150,justify="center")
    title.grid(row=1,column=0,sticky="n",padx=4,pady=(1,0))
    if desc:
        detail=tk.Label(frame,text=desc,bg="#0a2340",fg="#d8eaff",
                        font=("Segoe UI",8),wraplength=128,justify="center",
                        padx=3)
        detail.grid(row=2,column=0,sticky="n",padx=4,pady=(3,7))

    for w in (frame,icon,title):
        w.bind("<Button-1>",lambda e,fn=command:fn())
        w.bind("<Enter>",lambda e,f=frame:f.configure(highlightbackground="#ffffff"))
        w.bind("<Leave>",lambda e,f=frame,c=color:f.configure(highlightbackground=c))
    if desc:
        detail.bind("<Button-1>",lambda e,fn=command:fn())
    self.action_buttons.append(frame)

def show_info(self,title,body): messagebox.showinfo(title,body,parent=self.root)
def show_dashboard(self): self.status_var.set("Tableau de bord GNX-P1600 v2.1")
def pick_file_action(self,action):
    path=filedialog.askopenfilename(parent=self.root,title="Sélectionner un fichier")
    if not path:return
    self.source_var.set(path)
    if action=="encrypt": self.run_encrypt()
    elif action=="decrypt": self.run_decrypt()
    elif action=="hash": self.run_hash()

def start_dashboard_analysis(self,key):
    if not self.crypto_window or not self.crypto_window.winfo_exists(): self.open_cryptanalysis_center()
    self.start_cryptanalysis(key)
    self.log_dashboard(f"Démarrage analyse {key.upper()}…")

def log_dashboard(self,message):
    self.dashboard_log.insert("end",message+"\n"); self.dashboard_log.see("end")

def refresh_results(self):
    """Charge uniquement les rapports réellement présents, sans fabriquer de PASS."""
    import os as _os; folder=Path(_os.environ.get("LOCALAPPDATA",Path.home()/"AppData"/"Local"))/"GABX TECHNOLOGY"/"GABX NEXUS-CRYPT"/"REPORTS"/"CRYPTANALYSIS"
    mapping=[("avalanche_test.json","Diffusion & avalanche","mean_avalanche_percent","trials"),
             ("differential_test.json","Différentielle","mean_output_difference_percent","differential_trials"),
             ("linear_test.json","Linéaire","maximum_absolute_bias","samples"),
             ("algebraic_test.json","Cryptanalyse algébrique","algebraic_degree","samples"),
             ("collision_test.json","Analyse des collisions","collision_rate","samples"),
             ("preimage_test.json","Analyse des préimages","preimage_resistance","samples"),
             ("structural_test.json","Analyse structurelle","hamming_weight","samples"),
             ("integral_test.json","Cryptanalyse intégrale","saturation_ratio","samples")]
    for item in self.results_tree.get_children(): self.results_tree.delete(item)
    for filename,label,metric_key,samples_key in mapping:
        report_path=folder/filename
        if not report_path.exists(): continue
        try:
            data=json.loads(report_path.read_text(encoding="utf-8"))
            metric=data.get(metric_key)
            samples=data.get(samples_key,"—")
            if metric is None: detail="Mesures enregistrées"
            elif metric_key.endswith("bias"): detail=f"Biais max. : {metric:.6f}"
            else: detail=f"Moyenne : {metric:.4f} %"
            self.results_tree.insert("","end",values=(label,f"{samples:,}" if isinstance(samples,int) else samples,"MESURÉ",detail),tags=("measured",))
        except (OSError,ValueError,TypeError):
            self.results_tree.insert("","end",values=(label,"—","RAPPORT ILLISIBLE","À examiner"),tags=("error",))


def generate_pdf_report(self):
    export_full_pdf_report(self)

def draw_performance_chart(self):
    """Trace les historiques CPU/RAM à partir des mesures réellement collectées."""
    canvas=getattr(self,"performance_canvas",None)
    if canvas is None or not canvas.winfo_exists():
        return
    canvas.delete("all")
    w=max(canvas.winfo_width(),260); h=max(canvas.winfo_height(),78)
    left,right,top,bottom=30,w-10,8,h-18
    for pct in (0,25,50,75,100):
        y=bottom-(bottom-top)*pct/100
        canvas.create_line(left,y,right,y,fill="#12304a",dash=(2,3))
        canvas.create_text(23,y,text=str(pct),fill="#7896b2",font=("Segoe UI",7))
    canvas.create_text(right-58,top,text="CPU",anchor="nw",fill=CYAN,font=("Segoe UI",7,"bold"))
    canvas.create_text(right-25,top,text="RAM",anchor="nw",fill=GREEN,font=("Segoe UI",7,"bold"))
    def plot(values,color):
        if not values: return
        pts=[]
        for i,v in enumerate(values[-60:]):
            x=left+(right-left)*i/max(59,len(values[-60:])-1)
            y=bottom-(bottom-top)*max(0,min(100,v))/100
            pts.extend((x,y))
        if len(pts)>=4: canvas.create_line(*pts,fill=color,width=2,smooth=True)
    plot(self.performance_cpu,CYAN); plot(self.performance_ram,GREEN)
    canvas.create_text(right,bottom+14,text="Historique glissant · %",anchor="e",fill="#7896b2",font=("Segoe UI",7))

def update_system_metrics(self):
    """Met à jour les métriques système si psutil est installé."""
    try:
        import psutil
        cpu=psutil.cpu_percent(interval=None)
        mem=psutil.virtual_memory()
        self.cpu_var.set(f"CPU : {cpu:.0f} %")
        self.ram_var.set(f"RAM : {mem.used/1024**3:.1f} Go")
        if hasattr(self,"performance_cpu"):
            self.performance_cpu.append(cpu); self.performance_cpu=self.performance_cpu[-60:]
            self.performance_ram.append(mem.percent); self.performance_ram=self.performance_ram[-60:]
            self.draw_performance_chart()
    except Exception:
        self.cpu_var.set("CPU : indisponible")
        self.ram_var.set("RAM : indisponible")
    try:
        self.root.after(2000,self.update_system_metrics)
    except Exception:
        pass

















































