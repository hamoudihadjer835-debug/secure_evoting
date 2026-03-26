# ============================================================
#  voter_client.py  —  The Voter Client
#  Project: Secure E-Voting System
#  Each voter runs this on their own machine.
# ============================================================

import socket
import json
import os
from rsa_utils import encrypt, text_to_int
from Signature import sign


# ============================================================
#  CONFIGURATION
# ============================================================

SERVER_HOST = '127.0.0.1'  # server IP (use localhost for testing)
SERVER_PORT = 9999
KEYS_DIR    = "keys"


# ============================================================
#  STEP 1 — Load keys from files
# ============================================================

def load_voter_private_key(voter_id):
    """Load this voter's private key from their key file."""
    path = os.path.join(KEYS_DIR, f"{voter_id}_private.json")
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Private key not found for '{voter_id}'.\n"
            f"Expected file: {path}\n"
            f"Make sure you ran keygen.py first."
        )
    with open(path, "r") as f:
        data = json.load(f)
    return (data["d"], data["n"])


def load_server_public_key():
    """Load the server's public key (used to encrypt the vote)."""
    path = os.path.join(KEYS_DIR, "server_public.json")
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Server public key not found.\n"
            f"Expected file: {path}\n"
            f"Make sure you ran keygen.py first."
        )
    with open(path, "r") as f:
        data = json.load(f)
    return (data["e"], data["n"])


def load_candidates():
    """Load the list of valid candidates."""
    with open("candidates.json", "r") as f:
        return json.load(f)


# ============================================================
#  STEP 2 — Show the voting menu and get voter's choice
# ============================================================

def get_voter_input(candidates):
    """
    Display the voting interface in the terminal.
    Returns (voter_id, chosen_candidate).
    """
    print("\n" + "=" * 50)
    print("  Welcome to the E-Voting System")
    print("=" * 50)

    voter_id = input("\nEnter your voter ID: ").strip()
    if not voter_id:
        raise ValueError("Voter ID cannot be empty.")

    print("\nCandidates:")
    for i, candidate in enumerate(candidates, start=1):
        print(f"  [{i}] {candidate}")

    while True:
        choice = input("\nEnter the number of your choice: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            chosen = candidates[int(choice) - 1]
            break
        print(f"  Invalid choice. Please enter a number between 1 and {len(candidates)}.")

    print(f"\nYou selected: {chosen}")
    confirm = input("Confirm your vote? (yes/no): ").strip().lower()
    if confirm != "yes":
        print("Vote cancelled.")
        return None, None

    return voter_id, chosen


# ============================================================
#  STEP 3 — Encrypt, sign, and build the vote packet
# ============================================================

def prepare_vote_packet(voter_id, candidate, voter_private_key, server_public_key):
    """
    Build the full cryptographic packet to send to the server.

    Steps:
        1. Convert candidate name to integer
        2. Encrypt it with the server's public key  -> C
        3. Hash C and sign it with voter's private key -> S
        4. Build JSON packet: { voter_id, encrypted_vote, signature }
    """
    print("\n[*] Preparing vote packet...")

    # Step 1 + 2: encrypt the vote
    vote_int       = text_to_int(candidate)
    encrypted_vote = encrypt(vote_int, server_public_key)
    print(f"    Vote encrypted successfully.")

    # Step 3: sign the encrypted vote
    signature = sign(encrypted_vote, voter_private_key)
    print(f"    Vote signed successfully.")

    # Step 4: build the packet
    packet = {
        "voter_id"      : voter_id,
        "encrypted_vote": encrypted_vote,
        "signature"     : signature
    }

    return packet


# ============================================================
#  STEP 4 — Send the packet to the server over TCP socket
# ============================================================

def send_vote(packet):
    """
    Send the vote packet to the server and return the response.
    """
    print(f"\n[*] Connecting to server at {SERVER_HOST}:{SERVER_PORT}...")

    try:
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.connect((SERVER_HOST, SERVER_PORT))

        # Serialize and send
        raw_data = json.dumps(packet).encode('utf-8')
        client_socket.sendall(raw_data)

        # Signal end of transmission
        client_socket.shutdown(socket.SHUT_WR)

        # Wait for server response
        response = b""
        while True:
            chunk = client_socket.recv(4096)
            if not chunk:
                break
            response += chunk

        client_socket.close()
        return response.decode('utf-8')

    except ConnectionRefusedError:
        return "[ERROR] Could not connect to the server. Make sure voting_server.py is running."
    except Exception as e:
        return f"[ERROR] {e}"


# ============================================================
#  MAIN
# ============================================================

if __name__ == "__main__":

    try:
        # Load candidates list
        candidates = load_candidates()

        # Get voter input
        voter_id, chosen_candidate = get_voter_input(candidates)

        if voter_id is None:
            exit(0)

        # Load keys
        print("\n[*] Loading keys...")
        voter_private_key = load_voter_private_key(voter_id)
        server_public_key = load_server_public_key()
        print("    Keys loaded successfully.")

        # Prepare the cryptographic packet
        packet = prepare_vote_packet(
            voter_id,
            chosen_candidate,
            voter_private_key,
            server_public_key
        )

        # Send to server
        response = send_vote(packet)

        # Show server response
        print("\n" + "=" * 50)
        print("  Server Response:")
        print(f"  {response}")
        print("=" * 50 + "\n")

    except FileNotFoundError as e:
        print(f"\n[ERROR] {e}")
    except ValueError as e:
        print(f"\n[ERROR] {e}")
    except KeyboardInterrupt:
        print("\n\nVoting cancelled.")