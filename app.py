import tkinter as tk
from tkinter import ttk, filedialog, messagebox, Menu
import tkinter.scrolledtext as st
import dns.resolver
import threading
import concurrent.futures
import requests
import socket
import json
import webbrowser
import time
from queue import Queue
from datetime import datetime

# --- Dependency Check ---
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# --- ASSETS & CONSTANTS ---
FONT_MAIN = ("Consolas", 10)
FONT_HEADER = ("Segoe UI", 12, "bold")
FONT_TITLE = ("Segoe UI", 24, "bold")
FONT_MONO = ("Consolas", 9)

# Professional Light Palette
C_BG = "#ffffff"         # Pure White
C_PANEL = "#f8fafc"      # Very Light Gray (Slate 50)
C_ACCENT = "#0284c7"     # Professional Blue (Sky 600)
C_ACCENT_2 = "#7c3aed"   # Violet 600
C_TEXT = "#0f172a"       # Deep Navy/Black (Slate 900)
C_TEXT_DIM = "#64748b"   # Muted Gray (Slate 500)
C_SUCCESS = "#16a34a"    # Green 600
C_DANGER = "#dc2626"     # Red 600
C_BORDER = "#cbd5e1"     # Light Border (Slate 300)

class DefendiumButton(tk.Frame):
    """Professional Cyber Button"""
    def __init__(self, parent, text, command, color=C_ACCENT, width=15):
        super().__init__(parent, bg=C_BG, cursor="hand2")
        self.command = command
        self.color = color
        self.default_bg = "#e2e8f0" # Light Slate for button bg
        self.hover_bg = color
        self.text = text
        
        # Border Frame
        self.border = tk.Frame(self, bg=C_BORDER, padx=1, pady=1)
        self.border.pack(fill="both", expand=True)
        
        # Inner Content
        self.inner = tk.Label(self.border, text=text.upper(), font=("Segoe UI", 9, "bold"),
                             bg=self.default_bg, fg=self.color, width=width, height=2)
        self.inner.pack(fill="both", expand=True)
        
        # Bindings
        self.inner.bind("<Enter>", self.on_enter)
        self.inner.bind("<Leave>", self.on_leave)
        self.inner.bind("<Button-1>", lambda e: self.on_click())

    def on_enter(self, e):
        self.border.configure(bg=self.color)
        self.inner.configure(bg=self.hover_bg, fg="white") # Text becomes white on hover

    def on_leave(self, e):
        self.border.configure(bg=C_BORDER)
        self.inner.configure(bg=self.default_bg, fg=self.color)

    def on_click(self):
        if self.command:
            self.command()
            
    def set_state(self, state):
        if state == "disabled":
            self.inner.configure(fg=C_TEXT_DIM, cursor="arrow", bg="#f1f5f9")
            self.border.configure(bg="#f1f5f9")
            self.inner.unbind("<Button-1>")
            self.inner.unbind("<Enter>")
            self.inner.unbind("<Leave>")
        else:
            self.inner.configure(fg=self.color, cursor="hand2", bg=self.default_bg)
            self.border.configure(bg=C_BORDER)
            self.inner.bind("<Button-1>", lambda e: self.on_click())
            self.inner.bind("<Enter>", self.on_enter)
            self.inner.bind("<Leave>", self.on_leave)

class CyberEntry(tk.Entry):
    """Entry with Placeholder functionality"""
    def __init__(self, master=None, placeholder="PLACEHOLDER", color=C_ACCENT, **kwargs):
        super().__init__(master, **kwargs)
        self.placeholder = placeholder
        self.placeholder_color = C_TEXT_DIM
        self.default_fg = kwargs.get('fg', C_TEXT)
        self.color = color
        
        self.bind("<FocusIn>", self.foc_in)
        self.bind("<FocusOut>", self.foc_out)
        
        self.put_placeholder()
        
    def put_placeholder(self):
        self.insert(0, self.placeholder)
        self['fg'] = self.placeholder_color

    def foc_in(self, *args):
        if self['fg'] == self.placeholder_color or self.get() == self.placeholder:
            self.delete('0', 'end')
            self['fg'] = self.default_fg
            self.configure(insertbackground=self.color)

    def foc_out(self, *args):
        if not self.get():
            self.put_placeholder()

class CyberCard(tk.Frame):
    """HUD Style Stat Card"""
    def __init__(self, parent, title, icon=""):
        super().__init__(parent, bg=C_BG)
        
        # Outer Rim
        self.rim = tk.Frame(self, bg=C_BORDER, padx=1, pady=1)
        self.rim.pack(fill="both", expand=True)
        
        # Inner Body
        self.body = tk.Frame(self.rim, bg=C_PANEL, padx=15, pady=10)
        self.body.pack(fill="both", expand=True)
        
        # Header
        header_frame = tk.Frame(self.body, bg=C_PANEL)
        header_frame.pack(fill="x")
        
        tk.Label(header_frame, text=icon, font=("Segoe UI", 12), fg=C_ACCENT_2, bg=C_PANEL).pack(side="left")
        tk.Label(header_frame, text=f" {title}", font=("Segoe UI", 8, "bold"), fg=C_TEXT_DIM, bg=C_PANEL).pack(side="left")
        
        # Value
        self.value_lbl = tk.Label(self.body, text="0", font=("Consolas", 22, "bold"), fg=C_TEXT, bg=C_PANEL)
        self.value_lbl.pack(anchor="e", pady=(5, 0))
        
        # Deco Line
        tk.Frame(self.body, bg=C_ACCENT, height=2, width=30).pack(anchor="e")

    def set_value(self, val):
        self.value_lbl.config(text=str(val))

class SubdomainFinderApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Defendium // v5.0")
        self.root.geometry("1300x850")
        self.root.configure(bg=C_BG)
        
        # State
        self.is_scanning = False
        self.queue = Queue()
        self.wordlist = []
        self.found_subdomains = set() 
        self.stats = {"total": 0, "active": 0, "unique_ips": set()}
        self.start_time = None

        # Variables
        self.scan_mode = tk.StringVar(value="passive")
        self.check_ports = tk.BooleanVar(value=True)
        self.check_geo = tk.BooleanVar(value=True) 

        self.setup_styles()
        self.build_ui()
        self.create_context_menu()
        
        # Tick Loop
        self.root.after(100, self.process_queue)
        self.root.after(1000, self.update_timer)

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        
        # Treeview Styling
        style.configure("Treeview", 
                        background="white", 
                        foreground=C_TEXT, 
                        fieldbackground="white", 
                        borderwidth=0, 
                        font=FONT_MAIN,
                        rowheight=28)
        
        style.configure("Treeview.Heading", 
                        background=C_PANEL, 
                        foreground=C_TEXT_DIM, 
                        borderwidth=0, 
                        font=("Segoe UI", 9, "bold"))
        
        style.map("Treeview", 
                  background=[('selected', C_ACCENT)], 
                  foreground=[('selected', 'white')])

        # Scrollbar
        style.configure("Vertical.TScrollbar", 
                        background=C_PANEL, 
                        troughcolor=C_BG, 
                        borderwidth=0, 
                        arrowcolor=C_ACCENT)

    def build_ui(self):
        # --- HEADER ---
        header = tk.Frame(self.root, bg=C_PANEL, height=60)
        header.pack(fill="x", side="top")
        
        # Logo Area
        logo_frame = tk.Frame(header, bg=C_PANEL)
        logo_frame.pack(side="left", padx=20, pady=10)
        tk.Label(logo_frame, text="DEFENDIUM", font=("Impact", 20), fg=C_ACCENT, bg=C_PANEL).pack(side="left")
        
        # Status Indicator
        self.status_canvas = tk.Canvas(header, width=20, height=20, bg=C_PANEL, highlightthickness=0)
        self.status_canvas.pack(side="right", padx=20)
        self.status_light = self.status_canvas.create_oval(5, 5, 15, 15, fill=C_DANGER, outline="")
        
        # Timer
        self.lbl_timer = tk.Label(header, text="T+ 00:00:00", font=("Consolas", 12), fg=C_TEXT_DIM, bg=C_PANEL)
        self.lbl_timer.pack(side="right", padx=10)

        # --- MAIN SPLIT ---
        main_frame = tk.Frame(self.root, bg=C_BG)
        main_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # === LEFT PANEL (CONTROLS) ===
        left_panel = tk.Frame(main_frame, bg=C_PANEL, width=300)
        left_panel.pack(side="left", fill="y", padx=(0, 10))
        left_panel.pack_propagate(False) # Force width
        
        # Add a subtle border to the left panel
        lp_border = tk.Frame(left_panel, bg=C_BORDER, padx=1)
        lp_border.pack(fill="both", expand=True)
        
        lp_content = tk.Frame(lp_border, bg=C_PANEL, padx=15, pady=15)
        lp_content.pack(fill="both", expand=True)

        # Target Section
        self.create_section_label(lp_content, "TARGET IDENTIFIER")
        
        # Custom Input Box with Placeholder
        input_frame = tk.Frame(lp_content, bg=C_BORDER, padx=1, pady=1) # Border
        input_frame.pack(fill="x", pady=(0, 15))
        
        self.entry = CyberEntry(input_frame, placeholder="Enter Target Domain...", 
                              font=("Consolas", 11), bg="#ffffff", fg=C_TEXT, 
                              relief="flat", bd=5)
        self.entry.pack(fill="x")

        # Scan Mode (Using standard tk widgets for better dark theme control)
        self.create_section_label(lp_content, "INTRUSION METHOD")
        modes = [("PASSIVE (Stealth)", "passive"), ("ACTIVE (Brute)", "active"), ("HYBRID (Full)", "hybrid")]
        for txt, val in modes:
            tk.Radiobutton(lp_content, text=txt, variable=self.scan_mode, value=val, 
                         bg=C_PANEL, fg=C_TEXT, selectcolor=C_PANEL, activebackground=C_PANEL, 
                         activeforeground=C_ACCENT, font=("Segoe UI", 9), cursor="hand2").pack(anchor="w", pady=2)
        
        # Wordlist
        tk.Frame(lp_content, bg=C_PANEL, height=10).pack() # Spacer
        self.btn_load_wl = DefendiumButton(lp_content, "LOAD WORDLIST", self.load_wordlist, color=C_TEXT_DIM)
        self.btn_load_wl.pack(fill="x")
        self.lbl_wl_status = tk.Label(lp_content, text="NO DATA", font=("Consolas", 8), fg=C_DANGER, bg=C_PANEL)
        self.lbl_wl_status.pack(anchor="e", pady=(2, 15))

        # Modules
        self.create_section_label(lp_content, "ACTIVE MODULES")
        tk.Checkbutton(lp_content, text="PORT SCAN [80/443]", variable=self.check_ports,
                     bg=C_PANEL, fg=C_TEXT, selectcolor=C_PANEL, activebackground=C_PANEL,
                     activeforeground=C_ACCENT, font=("Segoe UI", 9), cursor="hand2").pack(anchor="w", pady=2)
                     
        tk.Checkbutton(lp_content, text="GEO-TRACKING", variable=self.check_geo,
                     bg=C_PANEL, fg=C_TEXT, selectcolor=C_PANEL, activebackground=C_PANEL,
                     activeforeground=C_ACCENT, font=("Segoe UI", 9), cursor="hand2").pack(anchor="w", pady=2)

        # Threads
        self.create_section_label(lp_content, "THREAD CONCURRENCY")
        self.scale_threads = tk.Scale(lp_content, from_=5, to=100, orient="horizontal", 
                                    bg=C_PANEL, fg=C_ACCENT, highlightthickness=0, bd=0,
                                    troughcolor=C_BORDER, activebackground=C_ACCENT,
                                    font=("Consolas", 8), sliderlength=15, width=8)
        self.scale_threads.set(20)
        self.scale_threads.pack(fill="x", pady=(0, 20))

        # Buttons
        tk.Label(lp_content, text="OPERATIONS", font=("Segoe UI", 9, "bold"), fg=C_TEXT_DIM, bg=C_PANEL).pack(anchor="w", pady=(20, 5))
        self.btn_start = DefendiumButton(lp_content, "INITIATE SCAN", self.start_scan, color=C_ACCENT)
        self.btn_start.pack(fill="x", pady=5)
        
        self.btn_stop = DefendiumButton(lp_content, "ABORT MISSION", self.stop_scan, color=C_DANGER)
        self.btn_stop.pack(fill="x", pady=5)
        self.btn_stop.set_state("disabled")


        # === RIGHT PANEL (DATA) ===
        right_panel = tk.Frame(main_frame, bg=C_BG)
        right_panel.pack(side="right", fill="both", expand=True)

        # Stats Row
        stats_row = tk.Frame(right_panel, bg=C_BG)
        stats_row.pack(fill="x", pady=(0, 10))
        
        self.card_subs = CyberCard(stats_row, "SUBDOMAINS", "🌐")
        self.card_subs.pack(side="left", fill="x", expand=True, padx=(0, 5))
        
        self.card_live = CyberCard(stats_row, "LIVE NODES", "⚡")
        self.card_live.pack(side="left", fill="x", expand=True, padx=5)
        
        self.card_ips = CyberCard(stats_row, "UNIQUE IPs", "🎯")
        self.card_ips.pack(side="left", fill="x", expand=True, padx=(5, 0))

        # Main Table Area
        table_border = tk.Frame(right_panel, bg=C_BORDER, padx=1, pady=1)
        table_border.pack(fill="both", expand=True)
        
        columns = ("sub", "ip", "loc", "ports", "svr")
        self.tree = ttk.Treeview(table_border, columns=columns, show="headings", selectmode="browse")
        
        self.tree.heading("sub", text="SUBDOMAIN")
        self.tree.heading("ip", text="IP ADDRESS")
        self.tree.heading("loc", text="LOCATION")
        self.tree.heading("ports", text="PORTS")
        self.tree.heading("svr", text="SERVER")
        
        self.tree.column("sub", width=300)
        self.tree.column("ip", width=120)
        self.tree.column("loc", width=150)
        self.tree.column("ports", width=80)
        self.tree.column("svr", width=150)
        
        # Scrollbar
        sb = ttk.Scrollbar(table_border, orient="vertical", command=self.tree.yview, style="Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=sb.set)
        
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        
        self.tree.bind("<Button-3>", self.show_context_menu)

        # Terminal Log
        tk.Label(right_panel, text="SYSTEM LOG", font=("Consolas", 8), fg=C_TEXT_DIM, bg=C_BG).pack(anchor="w", pady=(10, 0))
        
        log_border = tk.Frame(right_panel, bg=C_BORDER, padx=1, pady=1)
        log_border.pack(fill="x")
        log_border.pack_propagate(False)
        log_border.configure(height=150)
        
        self.log_text = st.ScrolledText(log_border, bg="#f1f5f9", fg=C_TEXT, font=("Consolas", 9), relief="flat")
        self.log_text.pack(fill="both", expand=True)
        self.log_message("SYSTEM INITIALIZED. WAITING FOR INPUT...")

    def create_section_label(self, parent, text):
        f = tk.Frame(parent, bg=C_PANEL)
        f.pack(fill="x", pady=(15, 5))
        tk.Label(f, text=" //", font=("Segoe UI", 8, "bold"), fg=C_ACCENT, bg=C_PANEL).pack(side="left")
        tk.Label(f, text=text, font=("Segoe UI", 8, "bold"), fg=C_TEXT, bg=C_PANEL).pack(side="left")

    # --- FUNCTIONALITY ---

    def log_message(self, msg, mtype="INFO"):
        """Adds a message to the terminal log"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        color = C_SUCCESS
        if mtype == "ERROR": color = C_DANGER
        if mtype == "WARN": color = "orange"
        
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{timestamp}] ", "dim")
        self.log_text.insert("end", f"[{mtype}] {msg}\n", mtype)
        self.log_text.tag_config("dim", foreground=C_TEXT_DIM)
        self.log_text.tag_config("INFO", foreground=C_SUCCESS)
        self.log_text.tag_config("ERROR", foreground=C_DANGER)
        self.log_text.tag_config("WARN", foreground="orange")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def toggle_inputs(self):
        pass

    def update_timer(self):
        if self.is_scanning and self.start_time:
            elapsed = int(time.time() - self.start_time)
            mins, secs = divmod(elapsed, 60)
            hours, mins = divmod(mins, 60)
            self.lbl_timer.config(text=f"T+ {hours:02}:{mins:02}:{secs:02}", fg=C_ACCENT)
            
            # Blink Effect
            color = C_SUCCESS if elapsed % 2 == 0 else "#005500"
            self.status_canvas.itemconfig(self.status_light, fill=color)
        else:
            self.status_canvas.itemconfig(self.status_light, fill=C_DANGER)
            
        self.root.after(500, self.update_timer)

    def load_wordlist(self):
        filename = filedialog.askopenfilename(title="Select Wordlist", filetypes=(("Text Files", "*.txt"), ("All Files", "*.*")))
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8', errors='ignore') as f:
                    self.wordlist = [line.strip() for line in f if line.strip()]
                self.lbl_wl_status.config(text=f"{len(self.wordlist)} LOADED", fg=C_SUCCESS)
                self.log_message(f"Wordlist loaded: {len(self.wordlist)} entries")
            except Exception as e:
                self.log_message(f"Failed to load wordlist: {e}", "ERROR")

    def start_scan(self):
        # Handle Placeholder Check
        raw_domain = self.entry.get().strip()
        if raw_domain == self.entry.placeholder or not raw_domain:
             self.log_message("Target domain missing", "ERROR")
             return
             
        domain = raw_domain
        mode = self.scan_mode.get()
        
        if mode != "passive" and not self.wordlist:
            self.log_message("Wordlist required for Active/Hybrid mode", "WARN")
            return

        self.is_scanning = True
        self.start_time = time.time()
        self.stats = {"total": 0, "active": 0, "unique_ips": set()}
        self.found_subdomains.clear()
        
        # UI Updates
        self.tree.delete(*self.tree.get_children())
        self.card_subs.set_value(0)
        self.card_live.set_value(0)
        self.card_ips.set_value(0)
        
        self.btn_start.set_state("disabled")
        self.btn_stop.set_state("normal")
        
        self.log_message(f"INITIALIZING SCAN ON: {domain} [{mode.upper()}]")
        
        threading.Thread(target=self.run_logic, args=(domain, mode), daemon=True).start()

    def run_logic(self, domain, mode):
        candidates = set()
        
        # 1. GATHER
        if mode in ["passive", "hybrid"]:
            self.queue.put(("LOG", "Querying crt.sh database..."))
            candidates.update(self.scan_crtsh(domain))
            self.queue.put(("LOG", "Querying HackerTarget API..."))
            candidates.update(self.scan_hackertarget(domain))

        if mode in ["active", "hybrid"]:
            self.queue.put(("LOG", "Generating wordlist permutations..."))
            for word in self.wordlist:
                candidates.add(f"{word}.{domain}")

        if not candidates:
            self.queue.put(("LOG", "No candidates found. Aborting."))
            self.queue.put(("DONE", None))
            return

        # 2. VERIFY
        self.queue.put(("LOG", f"Verifying {len(candidates)} candidates..."))
        max_threads = self.scale_threads.get()
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = [executor.submit(self.check_subdomain, sub) for sub in candidates]
            concurrent.futures.wait(futures)
        
        self.queue.put(("DONE", None))

    def scan_crtsh(self, domain):
        found = set()
        try:
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            resp = requests.get(url, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    name_value = entry['name_value']
                    subdomains = name_value.split('\n')
                    for sub in subdomains:
                        if "*" not in sub:
                            found.add(sub.lower())
        except Exception: pass
        return found

    def scan_hackertarget(self, domain):
        found = set()
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
            resp = requests.get(url, timeout=10)
            if resp.status_code == 200:
                lines = resp.text.split('\n')
                for line in lines:
                    if "," in line:
                        found.add(line.split(',')[0].lower())
        except Exception: pass
        return found

    def check_subdomain(self, fqdn):
        if not self.is_scanning: return
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            answers = resolver.resolve(fqdn, 'A')
            ip_address = answers[0].address
            
            if fqdn in self.found_subdomains: return
            self.found_subdomains.add(fqdn)

            ports_str = "-"
            server_header = "-"
            location = "-"

            if self.check_ports.get():
                open_ports = []
                for port in [80, 443]:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    if s.connect_ex((ip_address, port)) == 0:
                        open_ports.append(str(port))
                    s.close()
                if open_ports: ports_str = ", ".join(open_ports)

            if ports_str != "-":
                try:
                    proto = "https" if "443" in ports_str else "http"
                    r = requests.head(f"{proto}://{fqdn}", timeout=2)
                    server_header = r.headers.get('Server', 'Unknown')
                except: pass

            if self.check_geo.get():
                try:
                    geo = requests.get(f"http://ip-api.com/json/{ip_address}?fields=countryCode,isp", timeout=2).json()
                    location = f"{geo.get('countryCode', '?')} / {geo.get('isp', '?')}"
                except: location = "?"
            
            self.queue.put(("FOUND", (fqdn, ip_address, location, ports_str, server_header)))
        except: pass

    def process_queue(self):
        try:
            while not self.queue.empty():
                msg_type, data = self.queue.get_nowait()
                
                if msg_type == "FOUND":
                    self.tree.insert("", "end", values=data)
                    self.stats["total"] += 1
                    if data[3] != "-": self.stats["active"] += 1
                    self.stats["unique_ips"].add(data[1])
                    
                    self.card_subs.set_value(self.stats["total"])
                    self.card_live.set_value(self.stats["active"])
                    self.card_ips.set_value(len(self.stats["unique_ips"]))
                    
                elif msg_type == "LOG":
                    self.log_message(data)
                
                elif msg_type == "DONE":
                    self.stop_scan()
                    self.log_message("SCAN SEQUENCE COMPLETED", "INFO")
                    messagebox.showinfo("DEFENDIUM", f"Scan Complete. Found: {self.stats['total']}")

                elif msg_type == "WHOIS_UPDATE":
                    self.update_whois_window(data[0], data[1], data[2])

        except Exception: pass
        finally:
            self.root.after(100, self.process_queue)

    def stop_scan(self):
        self.is_scanning = False
        self.start_time = None
        self.btn_start.set_state("normal")
        self.btn_stop.set_state("disabled")
        self.lbl_timer.config(text="T+ 00:00:00", fg=C_TEXT_DIM)

    # --- CONTEXT MENU & WHOIS ---
    def create_context_menu(self):
        self.context_menu = Menu(self.root, tearoff=0, bg=C_PANEL, fg=C_TEXT, activebackground=C_ACCENT, activeforeground="black", relief="flat")
        self.context_menu.add_command(label="COPY SUBDOMAIN", command=lambda: self.copy_data(0))
        self.context_menu.add_command(label="COPY IP", command=lambda: self.copy_data(1))
        self.context_menu.add_separator()
        self.context_menu.add_command(label="WHOIS LOOKUP", command=self.initiate_whois)
        self.context_menu.add_command(label="OPEN HTTP", command=lambda: self.open_url("http"))
        self.context_menu.add_command(label="OPEN HTTPS", command=lambda: self.open_url("https"))

    def show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.context_menu.post(event.x_root, event.y_root)

    def copy_data(self, idx):
        sel = self.tree.selection()
        if sel:
            val = self.tree.item(sel[0])['values'][idx]
            self.root.clipboard_clear()
            self.root.clipboard_append(str(val))

    def open_url(self, proto):
        sel = self.tree.selection()
        if sel:
            sub = self.tree.item(sel[0])['values'][0]
            webbrowser.open(f"{proto}://{sub}")

    def initiate_whois(self):
        if not WHOIS_AVAILABLE:
            messagebox.showerror("Error", "python-whois library missing")
            return
        sel = self.tree.selection()
        if sel:
            sub = self.tree.item(sel[0])['values'][0]
            self.log_message(f"Fetching WHOIS for {sub}...")
            
            # Create Loading Window
            win = tk.Toplevel(self.root)
            win.title("DEFENDIUM // WHOIS")
            win.geometry("400x150")
            win.configure(bg=C_BG)
            win.resizable(False, False)
            
            # Center content
            frame = tk.Frame(win, bg=C_BG)
            frame.pack(expand=True, fill="both", padx=20, pady=20)
            
            tk.Label(frame, text=f"QUERYING: {sub}", font=("Segoe UI", 10, "bold"), fg=C_ACCENT, bg=C_BG).pack(pady=(0, 10))
            
            pb = ttk.Progressbar(frame, mode="indeterminate", length=250)
            pb.pack(pady=10)
            pb.start(15)
            
            tk.Label(frame, text="Retrieving registration data...", font=("Consolas", 9), fg=C_TEXT_DIM, bg=C_BG).pack()
            
            threading.Thread(target=self.run_whois, args=(sub, win), daemon=True).start()

    def run_whois(self, sub, win):
        try:
            w = whois.whois(sub)
            data = str(w)
        except Exception as e:
            data = f"LOOKUP FAILED: {e}"
            self.queue.put(("LOG", f"WHOIS failed: {e}"))
            
        self.queue.put(("WHOIS_UPDATE", (win, sub, data)))

    def update_whois_window(self, win, sub, data):
        if not win.winfo_exists(): return
        
        # Clear loading UI
        for widget in win.winfo_children():
            widget.destroy()
            
        win.geometry("700x600")
        win.resizable(True, True)
        
        tk.Label(win, text=f"WHOIS RECORD: {sub}", font=FONT_HEADER, fg=C_ACCENT, bg=C_BG).pack(pady=10)
        
        tf = tk.Frame(win, bg=C_BORDER, padx=1, pady=1)
        tf.pack(fill="both", expand=True, padx=20, pady=20)
        
        txt = st.ScrolledText(tf, bg=C_PANEL, fg=C_TEXT, font=FONT_MONO, relief="flat")
        txt.pack(fill="both", expand=True)
        txt.insert("1.0", data)
        txt.configure(state="disabled")

if __name__ == "__main__":
    root = tk.Tk()
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except: pass
    app = SubdomainFinderApp(root)
    root.mainloop()