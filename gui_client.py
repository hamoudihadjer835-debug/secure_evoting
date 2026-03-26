# ============================================================
#  gui_client.py  —  Graphical Voter Interface (tkinter)
#  Project: Secure E-Voting System
#  BONUS: +2 points
# ============================================================

import tkinter as tk
from tkinter import messagebox, ttk
import json
import os
import threading
from rsa_utils import encrypt, text_to_int
from Signature import sign
import socket


# ============================================================
#  CONFIGURATION
# ============================================================

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9999
KEYS_DIR    = "keys"


# ============================================================
#  HELPER FUNCTIONS (same logic as voter_client.py)
# ============================================================

def load_voter_private_key(voter_id):
    path = os.path.join(KEYS_DIR, f"{voter_id}_private.json")
    if not os.path.exists(path):
        raise FileNotFoundError(f"No private key found for '{voter_id}'.")
    with open(path, "r") as f:
        data = json.load(f)
    return (data["d"], data["n"])


def load_server_public_key():
    path = os.path.join(KEYS_DIR, "server_public.json")
    with open(path, "r") as f:
        data = json.load(f)
    return (data["e"], data["n"])


def load_candidates():
    with open("candidates.json", "r") as f:
        return json.load(f)


def send_vote_packet(voter_id, candidate):
    """
    Full cryptographic flow + send over socket.
    Returns the server's response string.
    """
    voter_private_key = load_voter_private_key(voter_id)
    server_public_key = load_server_public_key()

    # Encrypt the vote
    vote_int       = text_to_int(candidate)
    encrypted_vote = encrypt(vote_int, server_public_key)

    # Sign the encrypted vote
    signature = sign(encrypted_vote, voter_private_key)

    # Build packet
    packet   = {
        "voter_id"      : voter_id,
        "encrypted_vote": encrypted_vote,
        "signature"     : signature
    }

    # Send over TCP
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect((SERVER_HOST, SERVER_PORT))
    client_socket.sendall(json.dumps(packet).encode('utf-8'))
    client_socket.shutdown(socket.SHUT_WR)

    response = b""
    while True:
        chunk = client_socket.recv(4096)
        if not chunk:
            break
        response += chunk
    client_socket.close()

    return response.decode('utf-8')


# ============================================================
#  GUI APPLICATION CLASS
# ============================================================

class VotingApp:

    def __init__(self, root):
        self.root = root
        self.root.title("E-Voting System")
        self.root.geometry("480x520")
        self.root.resizable(False, False)
        self.root.configure(bg="#f5f5f5")

        self.candidates  = load_candidates()
        self.selected    = tk.StringVar(value="")
        self.voter_id_var = tk.StringVar()

        self.build_ui()


    def build_ui(self):
        """Build all UI elements."""

        # ---- Header ----
        header = tk.Frame(self.root, bg="#1a3c5e", height=70)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header, text="Secure E-Voting System",
            bg="#1a3c5e", fg="white",
            font=("Helvetica", 16, "bold")
        ).pack(expand=True)

        # ---- Main frame ----
        main = tk.Frame(self.root, bg="#f5f5f5", padx=40, pady=20)
        main.pack(fill="both", expand=True)

        # ---- Voter ID ----
        tk.Label(
            main, text="Voter ID",
            bg="#f5f5f5", fg="#333333",
            font=("Helvetica", 11, "bold"),
            anchor="w"
        ).pack(fill="x", pady=(10, 4))

        self.voter_entry = tk.Entry(
            main, textvariable=self.voter_id_var,
            font=("Helvetica", 12),
            relief="solid", bd=1,
            highlightthickness=1,
            highlightcolor="#1a3c5e"
        )
        self.voter_entry.pack(fill="x", ipady=6)

        # ---- Divider ----
        tk.Frame(main, bg="#dddddd", height=1).pack(fill="x", pady=18)

        # ---- Candidates ----
        tk.Label(
            main, text="Select your candidate",
            bg="#f5f5f5", fg="#333333",
            font=("Helvetica", 11, "bold"),
            anchor="w"
        ).pack(fill="x", pady=(0, 10))

        colors = ["#e8f4fd", "#edf7ed", "#fdf3e7"]
        borders = ["#2196F3", "#4CAF50", "#FF9800"]

        for i, candidate in enumerate(self.candidates):
            self.build_candidate_card(main, candidate, colors[i], borders[i])

        # ---- Status label ----
        self.status_var = tk.StringVar(value="")
        self.status_label = tk.Label(
            main, textvariable=self.status_var,
            bg="#f5f5f5", fg="#555555",
            font=("Helvetica", 10),
            wraplength=380
        )
        self.status_label.pack(pady=(14, 4))

        # ---- Submit button ----
        self.submit_btn = tk.Button(
            main, text="Cast My Vote",
            command=self.on_submit,
            bg="#1a3c5e", fg="white",
            font=("Helvetica", 12, "bold"),
            relief="flat", cursor="hand2",
            activebackground="#0d2b47",
            activeforeground="white",
            pady=10
        )
        self.submit_btn.pack(fill="x", pady=(6, 0))


    def build_candidate_card(self, parent, candidate, bg_color, border_color):
        """Build a clickable card for each candidate."""

        card = tk.Frame(
            parent,
            bg=bg_color,
            bd=0,
            highlightthickness=2,
            highlightbackground="#dddddd",
            cursor="hand2"
        )
        card.pack(fill="x", pady=4, ipady=6)

        rb = tk.Radiobutton(
            card,
            text=f"  {candidate}",
            variable=self.selected,
            value=candidate,
            bg=bg_color,
            font=("Helvetica", 12),
            fg="#222222",
            activebackground=bg_color,
            selectcolor=border_color,
            relief="flat",
            cursor="hand2",
            command=lambda c=card, b=border_color: self.highlight_card(c, b)
        )
        rb.pack(anchor="w", padx=10)

        # Clicking anywhere on the card selects it
        card.bind("<Button-1>", lambda e, r=rb: r.invoke())


    def highlight_card(self, selected_card, border_color):
        """Highlight the selected card and reset others."""
        for widget in selected_card.master.winfo_children():
            if isinstance(widget, tk.Frame) and widget != selected_card:
                widget.configure(highlightbackground="#dddddd")
        selected_card.configure(highlightbackground=border_color, highlightthickness=2)


    def set_status(self, message, color="#555555"):
        self.status_var.set(message)
        self.status_label.configure(fg=color)
        self.root.update()


    def on_submit(self):
        """Handle the Cast My Vote button click."""

        voter_id  = self.voter_id_var.get().strip()
        candidate = self.selected.get()

        # Validate inputs
        if not voter_id:
            messagebox.showwarning("Missing ID", "Please enter your Voter ID.")
            return

        if not candidate:
            messagebox.showwarning("No Selection", "Please select a candidate.")
            return

        # Confirm dialog
        confirmed = messagebox.askyesno(
            "Confirm Vote",
            f"You are voting for:\n\n  {candidate}\n\nAre you sure?"
        )
        if not confirmed:
            return

        # Disable button and show progress
        self.submit_btn.configure(state="disabled", text="Sending...")
        self.set_status("Encrypting and signing your vote...", "#1a3c5e")

        # Run in a thread so the GUI doesn't freeze
        thread = threading.Thread(
            target=self.submit_vote_thread,
            args=(voter_id, candidate),
            daemon=True
        )
        thread.start()


    def submit_vote_thread(self, voter_id, candidate):
        """Run the voting logic in a background thread."""
        try:
            response = send_vote_packet(voter_id, candidate)
            self.root.after(0, self.on_response, response)

        except FileNotFoundError as e:
            self.root.after(0, self.on_error, str(e))
        except ConnectionRefusedError:
            self.root.after(0, self.on_error,
                "Cannot connect to server.\nMake sure voting_server.py is running.")
        except Exception as e:
            self.root.after(0, self.on_error, str(e))


    def on_response(self, response):
        """Handle server response back on the main thread."""
        self.submit_btn.configure(state="normal", text="Cast My Vote")

        if "[ACCEPTED]" in response:
            self.set_status(response, "#2e7d32")
            messagebox.showinfo("Vote Accepted", response)
            # Reset the form
            self.voter_id_var.set("")
            self.selected.set("")
        else:
            self.set_status(response, "#c62828")
            messagebox.showerror("Vote Rejected", response)


    def on_error(self, message):
        """Handle errors back on the main thread."""
        self.submit_btn.configure(state="normal", text="Cast My Vote")
        self.set_status(f"Error: {message}", "#c62828")
        messagebox.showerror("Error", message)


# ============================================================
#  MAIN
# ============================================================

if __name__ == "__main__":
    root = tk.Tk()
    app  = VotingApp(root)
    root.mainloop()