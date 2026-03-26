# ============================================================
#  gui_server.py  —  Server Dashboard with live results (tkinter)
#  Project: Secure E-Voting System
#  BONUS: replaces the terminal voting_server.py with a GUI
# ============================================================

import tkinter as tk
from tkinter import messagebox
import threading
import socket
import json
import os
from rsa_utils import decrypt, int_to_text
from Signature import verify


# ============================================================
#  CONFIGURATION
# ============================================================

HOST      = '0.0.0.0'
PORT      = 9999
KEYS_DIR  = "keys"
DB_FILE   = "voters_db.json"
RESULTS_FILE = "results.json"


# ============================================================
#  DATA LOADING
# ============================================================

def load_server_private_key():
    path = os.path.join(KEYS_DIR, "server_private.json")
    with open(path, "r") as f:
        data = json.load(f)
    return (data["d"], data["n"])

def load_voters_db():
    with open(DB_FILE, "r") as f:
        data = json.load(f)
    return {vid: (k["e"], k["n"]) for vid, k in data.items()}

def load_candidates():
    with open("candidates.json", "r") as f:
        return json.load(f)

def save_results(results, voted_ids):
    with open(RESULTS_FILE, "w") as f:
        json.dump({"results": results, "voted_ids": list(voted_ids)}, f, indent=2)


# ============================================================
#  SERVER GUI CLASS
# ============================================================

class ServerDashboard:

    def __init__(self, root):
        self.root = root
        self.root.title("E-Voting Server Dashboard")
        self.root.geometry("560x640")
        self.root.resizable(False, False)
        self.root.configure(bg="#f0f0f0")

        # Load data
        self.server_private_key = load_server_private_key()
        self.voters_db          = load_voters_db()
        self.candidates         = load_candidates()
        self.results            = {c: 0 for c in self.candidates}
        self.voted_ids          = set()
        self.running            = False
        self.server_socket      = None

        self.build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)


    # ----------------------------------------------------------
    #  UI BUILDER
    # ----------------------------------------------------------

    def build_ui(self):

        # ---- Header ----
        header = tk.Frame(self.root, bg="#1a3c5e", height=65)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(
            header, text="E-Voting Server Dashboard",
            bg="#1a3c5e", fg="white",
            font=("Helvetica", 15, "bold")
        ).pack(expand=True)

        # ---- Status bar ----
        self.status_var = tk.StringVar(value="Server is stopped.")
        status_bar = tk.Frame(self.root, bg="#fff3cd", height=32)
        status_bar.pack(fill="x")
        status_bar.pack_propagate(False)
        self.status_label = tk.Label(
            status_bar, textvariable=self.status_var,
            bg="#fff3cd", fg="#856404",
            font=("Helvetica", 10)
        )
        self.status_label.pack(expand=True)

        # ---- Stats row ----
        stats_frame = tk.Frame(self.root, bg="#f0f0f0", pady=12)
        stats_frame.pack(fill="x", padx=30)

        self.total_var    = tk.StringVar(value="0")
        self.rejected_var = tk.StringVar(value="0")
        self.rejected_count = 0

        self.build_stat_card(stats_frame, "Total Votes", self.total_var, "#1a3c5e")
        self.build_stat_card(stats_frame, "Rejected",    self.rejected_var, "#c62828")

        # ---- Results bars ----
        tk.Label(
            self.root, text="Live Results",
            bg="#f0f0f0", fg="#333333",
            font=("Helvetica", 12, "bold")
        ).pack(anchor="w", padx=30, pady=(6, 4))

        self.bar_frames = {}
        self.bar_labels = {}
        bar_colors = ["#2196F3", "#4CAF50", "#FF9800"]

        results_container = tk.Frame(self.root, bg="#f0f0f0", padx=30)
        results_container.pack(fill="x")

        for i, candidate in enumerate(self.candidates):
            self.build_result_bar(results_container, candidate, bar_colors[i])

        # ---- Winner label ----
        self.winner_var = tk.StringVar(value="")
        self.winner_label = tk.Label(
            self.root, textvariable=self.winner_var,
            bg="#f0f0f0", fg="#2e7d32",
            font=("Helvetica", 13, "bold")
        )
        self.winner_label.pack(pady=8)

        # ---- Log box ----
        tk.Label(
            self.root, text="Activity Log",
            bg="#f0f0f0", fg="#333333",
            font=("Helvetica", 11, "bold")
        ).pack(anchor="w", padx=30, pady=(6, 2))

        log_frame = tk.Frame(self.root, bg="#f0f0f0", padx=30)
        log_frame.pack(fill="both", expand=True, pady=(0, 10))

        self.log_box = tk.Text(
            log_frame, height=10, state="disabled",
            font=("Courier", 9), bg="#1e1e1e", fg="#d4d4d4",
            relief="flat", wrap="word"
        )
        self.log_box.pack(fill="both", expand=True)

        # ---- Buttons ----
        btn_frame = tk.Frame(self.root, bg="#f0f0f0", pady=10)
        btn_frame.pack(fill="x", padx=30)

        self.start_btn = tk.Button(
            btn_frame, text="Start Server",
            command=self.start_server,
            bg="#2e7d32", fg="white",
            font=("Helvetica", 11, "bold"),
            relief="flat", cursor="hand2", padx=16, pady=8
        )
        self.start_btn.pack(side="left", padx=(0, 10))

        self.stop_btn = tk.Button(
            btn_frame, text="Stop Server",
            command=self.stop_server,
            bg="#c62828", fg="white",
            font=("Helvetica", 11, "bold"),
            relief="flat", cursor="hand2", padx=16, pady=8,
            state="disabled"
        )
        self.stop_btn.pack(side="left")


    def build_stat_card(self, parent, label, var, color):
        card = tk.Frame(parent, bg="white", relief="flat", bd=0,
                        highlightthickness=1, highlightbackground="#dddddd")
        card.pack(side="left", expand=True, fill="x", padx=(0, 10), ipady=8, ipadx=10)
        tk.Label(card, text=label, bg="white", fg="#777777",
                 font=("Helvetica", 9)).pack()
        tk.Label(card, textvariable=var, bg="white", fg=color,
                 font=("Helvetica", 22, "bold")).pack()


    def build_result_bar(self, parent, candidate, color):
        row = tk.Frame(parent, bg="#f0f0f0", pady=5)
        row.pack(fill="x")

        tk.Label(row, text=candidate, bg="#f0f0f0", fg="#333333",
                 font=("Helvetica", 10), width=14, anchor="w").pack(side="left")

        bar_bg = tk.Frame(row, bg="#e0e0e0", height=22, relief="flat")
        bar_bg.pack(side="left", fill="x", expand=True)
        bar_bg.pack_propagate(False)

        bar_fill = tk.Frame(bar_bg, bg=color, width=0, height=22)
        bar_fill.place(x=0, y=0, relheight=1)

        count_label = tk.Label(row, text="0", bg="#f0f0f0", fg="#333333",
                                font=("Helvetica", 10, "bold"), width=4)
        count_label.pack(side="left", padx=(6, 0))

        self.bar_frames[candidate] = (bar_bg, bar_fill)
        self.bar_labels[candidate] = count_label


    # ----------------------------------------------------------
    #  LOG
    # ----------------------------------------------------------

    def log(self, message):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", message + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")


    # ----------------------------------------------------------
    #  UPDATE RESULTS UI
    # ----------------------------------------------------------

    def update_results_ui(self):
        total = sum(self.results.values())
        self.total_var.set(str(total))

        for candidate, count in self.results.items():
            # Update count label
            self.bar_labels[candidate].configure(text=str(count))

            # Update bar width
            bar_bg, bar_fill = self.bar_frames[candidate]
            self.root.update_idletasks()
            bg_width = bar_bg.winfo_width()
            if total > 0:
                fill_width = int((count / total) * bg_width)
            else:
                fill_width = 0
            bar_fill.place(x=0, y=0, width=fill_width, relheight=1)

        # Update winner
        if total > 0:
            winner = max(self.results, key=self.results.get)
            self.winner_var.set(f"Current Leader:  {winner}")
        else:
            self.winner_var.set("")


    # ----------------------------------------------------------
    #  VOTE PROCESSING
    # ----------------------------------------------------------

    def increment_rejected(self):
        """Increment the rejected counter and update the UI label."""
        self.rejected_count += 1
        self.rejected_var.set(str(self.rejected_count))

    def process_vote(self, packet):
        try:
            voter_id       = packet["voter_id"]
            encrypted_vote = packet["encrypted_vote"]
            signature      = packet["signature"]
        except KeyError as e:
            self.log(f"[REJECTED] Malformed packet: {e}")
            self.increment_rejected()
            return "[REJECTED] Malformed packet."

        self.log(f"[*] Vote received from: {voter_id}")

        if voter_id not in self.voters_db:
            self.log(f"    [REJECTED] Unknown voter: {voter_id}")
            self.increment_rejected()
            return "[REJECTED] Voter not registered."

        if voter_id in self.voted_ids:
            self.log(f"    [REJECTED] {voter_id} already voted.")
            self.increment_rejected()
            return "[REJECTED] You have already voted."

        voter_public_key = self.voters_db[voter_id]
        if not verify(signature, encrypted_vote, voter_public_key):
            self.log(f"    [REJECTED] Invalid signature from {voter_id}.")
            self.increment_rejected()
            return "[REJECTED] Invalid signature."

        try:
            vote_int  = decrypt(encrypted_vote, self.server_private_key)
            vote_text = int_to_text(vote_int)
        except Exception as e:
            self.log(f"    [REJECTED] Decryption error: {e}")
            self.increment_rejected()
            return "[REJECTED] Decryption failed."

        if vote_text not in self.results:
            self.log(f"    [REJECTED] Invalid candidate: {vote_text}")
            self.increment_rejected()
            return "[REJECTED] Invalid candidate."

        self.results[vote_text] += 1
        self.voted_ids.add(voter_id)
        save_results(self.results, self.voted_ids)

        self.log(f"    [ACCEPTED] {voter_id} voted for {vote_text}")
        self.root.after(0, self.update_results_ui)

        return f"[ACCEPTED] Your vote for '{vote_text}' has been counted."


    # ----------------------------------------------------------
    #  SERVER THREAD
    # ----------------------------------------------------------

    def server_thread(self):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((HOST, PORT))
        self.server_socket.listen(5)
        self.server_socket.settimeout(1.0)

        self.root.after(0, lambda: self.set_status(f"Server running on port {PORT}...", "#d4edda", "#155724"))
        self.log(f"[+] Server started on port {PORT}")

        while self.running:
            try:
                client_socket, addr = self.server_socket.accept()
                self.log(f"[+] Connection from {addr[0]}")

                raw = b""
                while True:
                    chunk = client_socket.recv(65536)
                    if not chunk:
                        break
                    raw += chunk

                try:
                    packet   = json.loads(raw.decode('utf-8'))
                    response = self.process_vote(packet)
                except json.JSONDecodeError:
                    response = "[REJECTED] Invalid JSON."

                client_socket.sendall(response.encode('utf-8'))
                client_socket.close()

            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    self.log(f"[ERROR] {e}")


    # ----------------------------------------------------------
    #  START / STOP
    # ----------------------------------------------------------

    def set_status(self, msg, bg, fg):
        self.status_var.set(msg)
        self.status_label.configure(bg=bg, fg=fg)
        self.status_label.master.configure(bg=bg)

    def start_server(self):
        self.running = True
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        t = threading.Thread(target=self.server_thread, daemon=True)
        t.start()

    def stop_server(self):
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.set_status("Server stopped.", "#fff3cd", "#856404")
        self.log("[!] Server stopped.")

    def on_close(self):
        self.stop_server()
        self.root.destroy()


# ============================================================
#  MAIN
# ============================================================

if __name__ == "__main__":
    root = tk.Tk()
    app  = ServerDashboard(root)
    root.mainloop()