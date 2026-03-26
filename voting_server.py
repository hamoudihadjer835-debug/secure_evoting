# ============================================================
#  voting_server.py  —  The Voting Server (Digital Ballot Box)
#  Project: Secure E-Voting System
#  Run this FIRST, before any voter connects.
# ============================================================

import socket
import json
import os
from rsa_utils import decrypt, int_to_text
from Signature import verify


# ============================================================
#  CONFIGURATION
# ============================================================

HOST = '0.0.0.0'   # listen on all network interfaces
PORT = 9999         # port number (must match client)
KEYS_DIR  = "keys"
DB_FILE   = "voters_db.json"
RESULTS_FILE = "results.json"


# ============================================================
#  STEP 1 — Load all required data at startup
# ============================================================

def load_server_private_key():
    """Load the server's private key from file."""
    path = os.path.join(KEYS_DIR, "server_private.json")
    with open(path, "r") as f:
        data = json.load(f)
    return (data["d"], data["n"])


def load_voters_db():
    """Load all voters' public keys from the database."""
    with open(DB_FILE, "r") as f:
        data = json.load(f)
    # Convert to tuples: { voter_id: (e, n) }
    voters = {}
    for voter_id, key in data.items():
        voters[voter_id] = (key["e"], key["n"])
    return voters


def load_candidates():
    """Load the list of candidates."""
    with open("candidates.json", "r") as f:
        return json.load(f)


# ============================================================
#  STEP 2 — Initialize vote counters
# ============================================================

def init_results(candidates):
    """Create a results dictionary with 0 votes for each candidate."""
    return {candidate: 0 for candidate in candidates}


# ============================================================
#  STEP 3 — Save results to file (bonus: persistence)
# ============================================================

def save_results(results, voted_ids):
    """Save current results and voted IDs to a JSON file."""
    data = {
        "results": results,
        "voted_ids": list(voted_ids)
    }
    with open(RESULTS_FILE, "w") as f:
        json.dump(data, f, indent=2)


def load_results(candidates):
    """Load existing results if server was restarted."""
    if not os.path.exists(RESULTS_FILE):
        return init_results(candidates), set()

    with open(RESULTS_FILE, "r") as f:
        data = json.load(f)

    results   = data.get("results", init_results(candidates))
    voted_ids = set(data.get("voted_ids", []))
    return results, voted_ids


# ============================================================
#  STEP 4 — Display current results in the terminal
# ============================================================

def display_results(results):
    """Print the current vote tally to the terminal."""
    print("\n  --- Current Results ---")
    total = sum(results.values())
    for candidate, count in results.items():
        bar = "#" * count
        print(f"  {candidate:<15} : {count} votes  {bar}")
    print(f"  Total votes cast : {total}")

    if total > 0:
        winner = max(results, key=results.get)
        print(f"  Current winner   : {winner}")
    print("  -----------------------\n")


# ============================================================
#  STEP 5 — Process a single vote packet from a client
# ============================================================

def process_vote(packet, server_private_key, voters_db, results, voted_ids):
    """
    Process one incoming vote packet.
    Returns a response string to send back to the client.

    Packet structure (JSON):
        {
            "voter_id"      : "ali",
            "encrypted_vote": 12345678...,
            "signature"     : 98765432...
        }

    Steps:
        1. Parse the packet
        2. Check voter exists in database
        3. Check voter has not already voted
        4. Verify the digital signature
        5. Decrypt the vote
        6. Check the vote is a valid candidate
        7. Count the vote
    """

    # --- Step 1: Parse packet ---
    try:
        voter_id       = packet["voter_id"]
        encrypted_vote = packet["encrypted_vote"]
        signature      = packet["signature"]
    except KeyError as e:
        return f"[REJECTED] Malformed packet. Missing field: {e}"

    print(f"[*] Received vote from: {voter_id}")

    # --- Step 2: Check voter exists ---
    if voter_id not in voters_db:
        print(f"    [REJECTED] Unknown voter: {voter_id}")
        return f"[REJECTED] Voter '{voter_id}' is not registered."

    voter_public_key = voters_db[voter_id]

    # --- Step 3: Anti-double-vote check ---
    if voter_id in voted_ids:
        print(f"    [REJECTED] {voter_id} already voted.")
        return f"[REJECTED] You have already voted."

    # --- Step 4: Verify digital signature ---
    is_valid = verify(signature, encrypted_vote, voter_public_key)
    if not is_valid:
        print(f"    [REJECTED] Invalid signature from {voter_id}.")
        return "[REJECTED] Invalid signature. Vote rejected."

    print(f"    [OK] Signature verified.")

    # --- Step 5: Decrypt the vote ---
    try:
        vote_int  = decrypt(encrypted_vote, server_private_key)
        vote_text = int_to_text(vote_int)
    except Exception as e:
        print(f"    [REJECTED] Decryption failed: {e}")
        return "[REJECTED] Could not decrypt the vote."

    print(f"    [OK] Decrypted vote: {vote_text}")

    # --- Step 6: Check it's a valid candidate ---
    if vote_text not in results:
        print(f"    [REJECTED] Invalid candidate: {vote_text}")
        return f"[REJECTED] '{vote_text}' is not a valid candidate."

    # --- Step 7: Count the vote ---
    results[vote_text] += 1
    voted_ids.add(voter_id)

    print(f"    [COUNTED] Vote for '{vote_text}' accepted.")
    display_results(results)
    save_results(results, voted_ids)

    return f"[ACCEPTED] Your vote for '{vote_text}' has been counted."


# ============================================================
#  MAIN — Start the server and listen for connections
# ============================================================

if __name__ == "__main__":

    print("=" * 55)
    print("  E-Voting Server Starting...")
    print("=" * 55)

    # Load everything
    server_private_key = load_server_private_key()
    voters_db          = load_voters_db()
    candidates         = load_candidates()
    results, voted_ids = load_results(candidates)

    print(f"[+] Server private key loaded.")
    print(f"[+] Voters database loaded: {len(voters_db)} voters.")
    print(f"[+] Candidates: {candidates}")
    print(f"[+] Previous results loaded: {results}")

    # Create the TCP socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((HOST, PORT))
    server_socket.listen(5)

    print(f"\n[+] Server listening on port {PORT}...")
    print(f"    Waiting for voters to connect...\n")

    # Main loop — keep accepting connections
    while True:
        try:
            client_socket, client_address = server_socket.accept()
            print(f"[+] Connection from {client_address}")

            # Receive data from client
            raw_data = b""
            while True:
                chunk = client_socket.recv(65536)
                if not chunk:
                    break
                raw_data += chunk

            # Parse JSON packet
            try:
                packet = json.loads(raw_data.decode('utf-8'))
            except json.JSONDecodeError:
                response = "[REJECTED] Could not parse packet."
                client_socket.sendall(response.encode('utf-8'))
                client_socket.close()
                continue

            # Process the vote
            response = process_vote(
                packet,
                server_private_key,
                voters_db,
                results,
                voted_ids
            )

            # Send response back to client
            client_socket.sendall(response.encode('utf-8'))
            client_socket.close()

        except KeyboardInterrupt:
            print("\n[!] Server shutting down...")
            display_results(results)
            save_results(results, voted_ids)
            server_socket.close()
            break
        except Exception as e:
            print(f"[ERROR] {e}")
            continue